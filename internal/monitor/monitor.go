// Package monitor turns raw ARP sightings into a live picture of the network:
// which devices are present, what they are, and when they came and went.
//
// All device state lives in a single goroutine (Run) and is mutated only in
// response to messages. Probes run concurrently and report back over channels,
// so nothing slow ever blocks the state machine or the UI.
package monitor

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/netif"
	"github.com/rafael-takahashi/lanscan/internal/oui"
)

const (
	eventBuffer = 256
	probeBuffer = 128
)

type Monitor struct {
	cfg     Config
	ifi     *netif.Iface
	scanner Scanner
	prober  Prober

	events chan Event

	sweepDone chan sweepOutcome
	probes    chan probeResult
	snapshots chan chan []device.Device
	watchlist chan map[string]bool

	// Owned exclusively by Run.
	devices     map[string]*device.Device
	pendingName map[string]time.Time
	// watched narrows recurring enrichment to the devices the user singled
	// out. Empty means no narrowing was asked for, so everything is enriched.
	watched map[string]bool
	// nextPing throttles latency probes. Passive ARP sightings arrive in
	// bursts from chatty hosts, and one probe goroutine per sighting would be
	// unbounded.
	nextPing map[string]time.Time
	// pingFailureReported keeps a broken latency probe to one log line rather
	// than one per device per sweep.
	pingFailureReported bool
	// pingAnswered and pingsUnanswered separate a network where some hosts
	// decline to answer ICMP from one where the probe is reaching nobody.
	pingAnswered    bool
	pingsUnanswered int

	// discoveryCursor is how far the rolling walk of the address space has
	// got. It wraps rather than finishing: an address that answered nothing an
	// hour ago may answer now.
	discoveryCursor int
	// sweeping guards against a second sweep starting while one is in flight,
	// which would put two writers on one ARP socket and multiply the very
	// broadcast load the request spacing exists to limit.
	sweeping        bool
	overrunReported bool
}

// sweepOutcome closes out one sweep. The failed case matters as much as the
// successful one, because it is what releases the in-flight guard.
type sweepOutcome struct {
	startedAt time.Time
	completed bool
}

func New(ifi *netif.Iface, scanner Scanner, prober Prober, cfg Config) *Monitor {
	return &Monitor{
		cfg:         cfg,
		ifi:         ifi,
		scanner:     scanner,
		prober:      prober,
		events:      make(chan Event, eventBuffer),
		sweepDone:   make(chan sweepOutcome, 1),
		probes:      make(chan probeResult, probeBuffer),
		snapshots:   make(chan chan []device.Device),
		watchlist:   make(chan map[string]bool),
		devices:     map[string]*device.Device{},
		pendingName: map[string]time.Time{},
		nextPing:    map[string]time.Time{},
	}
}

// Events delivers joins, leaves and notices. Closed when Run returns.
func (m *Monitor) Events() <-chan Event { return m.events }

// Devices returns a sorted snapshot of the table. Safe to call from any
// goroutine, including the UI's.
func (m *Monitor) Devices(ctx context.Context) []device.Device {
	reply := make(chan []device.Device, 1)
	select {
	case m.snapshots <- reply:
	case <-ctx.Done():
		return nil
	}
	select {
	case devices := <-reply:
		return devices
	case <-ctx.Done():
		return nil
	}
}

// SetWatched narrows recurring enrichment - the per-interval ping and the
// hostname retries - to the given device keys, as produced by device.Key. An
// empty or nil map restores enrichment for every device.
//
// Arrival enrichment is deliberately not affected: the columns it fills are
// what a watch list is chosen from, so a device must be described before it can
// be judged worth watching.
//
// Safe to call from any goroutine, including the UI's. The caller must not
// mutate the map afterwards.
func (m *Monitor) SetWatched(ctx context.Context, keys map[string]bool) {
	select {
	case m.watchlist <- keys:
	case <-ctx.Done():
	}
}

// watching reports whether a device earns recurring enrichment.
func (m *Monitor) watching(key string) bool {
	return len(m.watched) == 0 || m.watched[key]
}

func (m *Monitor) Run(ctx context.Context) error {
	defer close(m.events)
	m.announceStart(ctx)

	ticker := time.NewTicker(m.cfg.SweepInterval)
	defer ticker.Stop()
	m.startSweep(ctx) // don't wait a full interval for the first picture

	return m.dispatch(ctx, ticker.C)
}

func (m *Monitor) announceStart(ctx context.Context) {
	m.addSelf()
	m.emit(Event{Kind: EventInfo, At: time.Now(), Text: startupNotice(m.ifi)})
	if notice := m.discoveryNotice(); notice != "" {
		m.emit(Event{Kind: EventInfo, At: time.Now(), Text: notice})
	}
	go m.listen(ctx)
}

// slowDiscoveryPass is when a full walk of the address space is long enough to
// be worth mentioning at startup.
const slowDiscoveryPass = 2 * time.Minute

// discoveryNotice states the one cost of rationing the walk: on a large subnet
// a device that is online, silent and never seen before can take a full pass
// to appear. Devices that announce themselves - which is nearly all of them -
// are unaffected, and so is every device already in the table.
func (m *Monitor) discoveryNotice() string {
	pass := m.discoveryPass()
	if pass < slowDiscoveryPass {
		return ""
	}
	return "a full sweep of " + m.ifi.Prefix.String() + " takes " + roughly(pass) +
		"; devices that announce themselves still appear at once"
}

// discoveryPass is how long the rolling walk needs to reach every address.
func (m *Monitor) discoveryPass() time.Duration {
	batch := m.discoveryBatch()
	if batch <= 0 {
		return 0
	}
	ticks := (m.ifi.HostCount() + batch - 1) / batch
	return time.Duration(ticks) * m.cfg.SweepInterval
}

func roughly(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("~%dm", int(d.Round(time.Minute).Minutes()))
	}
	return fmt.Sprintf("~%.1fh", d.Hours())
}

func (m *Monitor) listen(ctx context.Context) {
	if err := m.scanner.Listen(ctx); err != nil && ctx.Err() == nil {
		m.emit(Event{Kind: EventError, At: time.Now(), Text: "ARP listener stopped: " + err.Error()})
	}
}

func (m *Monitor) dispatch(ctx context.Context, sweepTick <-chan time.Time) error {
	sightings := m.scanner.Sightings()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case sighting, open := <-sightings:
			if !open {
				return nil
			}
			m.observe(ctx, sighting)
		case <-sweepTick:
			m.startSweep(ctx)
		case outcome := <-m.sweepDone:
			m.sweeping = false
			if outcome.completed {
				m.reconcile(outcome.startedAt)
			}
		case result := <-m.probes:
			m.applyProbe(result)
		case reply := <-m.snapshots:
			reply <- m.snapshot()
		case keys := <-m.watchlist:
			m.watched = keys
		}
	}
}

func startupNotice(ifi *netif.Iface) string {
	notice := "watching " + ifi.Prefix.String() + " on " + ifi.Name
	// Naming the database file would double the length of this line in a
	// narrow log pane; whether vendors resolve at all is the useful part.
	if oui.Source() == "" {
		notice += " · no vendor database found"
	}
	return notice
}

// startSweep fires a sweep in the background and reports the start time back
// once replies have had time to arrive.
func (m *Monitor) startSweep(ctx context.Context) {
	if m.sweeping {
		m.reportSweepOverrun()
		return
	}
	targets := m.sweepTargets()
	m.sweeping = true
	startedAt := time.Now()
	go func() {
		if err := m.scanner.Sweep(ctx, targets, m.cfg.RequestSpacing); err != nil {
			if ctx.Err() == nil {
				m.emit(Event{Kind: EventError, At: time.Now(), Text: "sweep failed: " + err.Error()})
			}
			m.finishSweep(ctx, sweepOutcome{startedAt: startedAt})
			return
		}
		m.finishSweep(ctx, sweepOutcome{startedAt: startedAt, completed: true})
	}()
}

// reportSweepOverrun explains a skipped tick once. It means -interval is
// shorter than a sweep plus its reply grace, which is a setting the user chose
// and can change; repeating it every tick would bury the log.
func (m *Monitor) reportSweepOverrun() {
	if m.overrunReported {
		return
	}
	m.overrunReported = true
	m.emit(Event{Kind: EventInfo, At: time.Now(),
		Text: "sweep still running at the next tick; -interval is shorter than a sweep takes"})
}

func (m *Monitor) finishSweep(ctx context.Context, outcome sweepOutcome) {
	select {
	case <-time.After(m.cfg.ReplyGrace):
	case <-ctx.Done():
		return
	}
	select {
	case m.sweepDone <- outcome:
	case <-ctx.Done():
	}
}

// sweepTargets is one tick's worth of ARP requests: every device we already
// know, plus a slice of the addresses we have not walked recently.
//
// The split is what makes a sweep cost the same on a /16 as on a /24. Presence
// - has a known device gone quiet? - only ever needed the known devices, and
// there are tens of those on any network. Walking the address space is
// discovery, and discovery is a backstop: a device that joins announces itself
// and the listener hears it within a second, so the walk can be spread over as
// many ticks as the subnet needs.
func (m *Monitor) sweepTargets() []netip.Addr {
	targets := m.knownAddrs()
	asked := make(map[netip.Addr]bool, len(targets))
	for _, ip := range targets {
		asked[ip] = true
	}
	for _, ip := range m.discoverySlice() {
		if !asked[ip] {
			targets = append(targets, ip)
		}
	}
	return targets
}

// knownAddrs is every device in the table, offline ones included: an offline
// row is one we are still waiting to see again, and asking is how we notice it
// came back.
func (m *Monitor) knownAddrs() []netip.Addr {
	addrs := make([]netip.Addr, 0, len(m.devices))
	for _, tracked := range m.devices {
		if tracked.IsSelf {
			continue
		}
		addrs = append(addrs, tracked.IP)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	return addrs
}

// discoverySlice advances the rolling walk by one tick's worth of addresses.
func (m *Monitor) discoverySlice() []netip.Addr {
	total := m.ifi.HostCount()
	if total <= 0 {
		return nil
	}
	count := min(m.discoveryBatch(), total)
	addrs := make([]netip.Addr, 0, count)
	for i := 0; i < count; i++ {
		addrs = append(addrs, m.ifi.HostAt((m.discoveryCursor+i)%total))
	}
	m.discoveryCursor = (m.discoveryCursor + count) % total
	return addrs
}

// discoveryBatch turns the tick's time budget into a number of addresses,
// since what the budget really rations is airtime, not arithmetic.
func (m *Monitor) discoveryBatch() int {
	if m.cfg.RequestSpacing <= 0 {
		return m.ifi.HostCount()
	}
	return max(1, int(m.cfg.DiscoveryBudget/m.cfg.RequestSpacing))
}

// emit posts an event, dropping it rather than stalling the state machine if
// nobody is draining the log.
func (m *Monitor) emit(event Event) {
	select {
	case m.events <- event:
	default:
	}
}
