// Package monitor turns raw ARP sightings into a live picture of the network:
// which devices are present, what they are, and when they came and went.
//
// All device state lives in a single goroutine (Run) and is mutated only in
// response to messages. Probes run concurrently and report back over channels,
// so nothing slow ever blocks the state machine or the UI.
package monitor

import (
	"context"
	"time"

	"lanscan/internal/device"
	"lanscan/internal/netif"
	"lanscan/internal/oui"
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

	sweepDone chan time.Time
	probes    chan probeResult
	snapshots chan chan []device.Device

	// Owned exclusively by Run.
	devices     map[string]*device.Device
	pendingName map[string]time.Time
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
}

func New(ifi *netif.Iface, scanner Scanner, prober Prober, cfg Config) *Monitor {
	return &Monitor{
		cfg:         cfg,
		ifi:         ifi,
		scanner:     scanner,
		prober:      prober,
		events:      make(chan Event, eventBuffer),
		sweepDone:   make(chan time.Time, 1),
		probes:      make(chan probeResult, probeBuffer),
		snapshots:   make(chan chan []device.Device),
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
	go m.listen(ctx)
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
		case startedAt := <-m.sweepDone:
			m.reconcile(startedAt)
		case result := <-m.probes:
			m.applyProbe(result)
		case reply := <-m.snapshots:
			reply <- m.snapshot()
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
	startedAt := time.Now()
	go func() {
		if err := m.scanner.Sweep(ctx, m.cfg.RequestSpacing); err != nil {
			if ctx.Err() == nil {
				m.emit(Event{Kind: EventError, At: time.Now(), Text: "sweep failed: " + err.Error()})
			}
			return
		}
		m.reportSweepDone(ctx, startedAt)
	}()
}

func (m *Monitor) reportSweepDone(ctx context.Context, startedAt time.Time) {
	select {
	case <-time.After(m.cfg.ReplyGrace):
	case <-ctx.Done():
		return
	}
	select {
	case m.sweepDone <- startedAt:
	case <-ctx.Done():
	}
}

// emit posts an event, dropping it rather than stalling the state machine if
// nobody is draining the log.
func (m *Monitor) emit(event Event) {
	select {
	case m.events <- event:
	default:
	}
}
