package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/mocks"
	"github.com/rafael-takahashi/lanscan/internal/netif"
	"github.com/rafael-takahashi/lanscan/internal/probe"
	"github.com/rafael-takahashi/lanscan/internal/scan"
)

func TestMocksSatisfyInterfaces(t *testing.T) {
	var _ Scanner = mocks.NewScanner(1)
	var _ Prober = mocks.NewProber()
}

var (
	selfIP    = netip.MustParseAddr("192.168.18.11")
	peerIP    = netip.MustParseAddr("192.168.18.5")
	peerMAC   = net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	selfMAC   = net.HardwareAddr{0x30, 0x56, 0x0f, 0x1d, 0x1c, 0x4e}
	testIface = &netif.Iface{
		Interface: &net.Interface{Name: "test0", HardwareAddr: selfMAC},
		Self:      selfIP,
		Prefix:    netip.MustParsePrefix("192.168.18.0/24"),
	}
)

func newTestMonitor(cfg Config) (*Monitor, *mocks.Scanner, *mocks.Prober) {
	scanner := mocks.NewScanner(16)
	prober := mocks.NewProber()
	return New(testIface, scanner, prober, cfg), scanner, prober
}

// fastConfig keeps the sweep loop out of the way of tests that only care about
// sighting handling.
func fastConfig() Config {
	cfg := DefaultConfig()
	cfg.SweepInterval = time.Hour
	cfg.ReplyGrace = 10 * time.Millisecond
	cfg.ProbeTimeout = 50 * time.Millisecond
	return cfg
}

func trackDevice(m *Monitor, d *device.Device) *device.Device {
	m.devices[d.Key()] = d
	return d
}

func onlinePeer() *device.Device {
	return &device.Device{
		IP:        peerIP,
		MAC:       peerMAC,
		Status:    device.Online,
		LastSeen:  time.Now().Add(-time.Minute),
		LatencyMS: 12,
	}
}

func drainEvents(m *Monitor) []Event {
	var events []Event
	for {
		select {
		case e := <-m.events:
			events = append(events, e)
		default:
			return events
		}
	}
}

// awaitEvent consumes events until one of the wanted kind arrives.
func awaitEvent(t *testing.T, events <-chan Event, want EventKind) Event {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case e, open := <-events:
			if !open {
				t.Fatalf("event stream closed before a %v arrived", want)
			}
			if e.Kind == want {
				return e
			}
		case <-deadline:
			t.Fatalf("timed out waiting for a %v event", want)
		}
	}
}

// A device missing from a single sweep must not be reported as gone: Wi-Fi
// power saving routinely makes devices skip one. This is the debounce that
// stops the notification stream from flapping.
func TestReconcileDebouncesTransientMisses(t *testing.T) {
	cfg := fastConfig()
	cfg.MissThreshold = 2
	m, _, _ := newTestMonitor(cfg)
	tracked := trackDevice(m, onlinePeer())

	m.reconcile(time.Now())
	if tracked.Status != device.Online {
		t.Fatal("device went offline after a single miss")
	}
	if tracked.Misses != 1 {
		t.Errorf("Misses = %d, want 1", tracked.Misses)
	}
	if events := drainEvents(m); len(events) != 0 {
		t.Errorf("unexpected events after one miss: %+v", events)
	}

	m.reconcile(time.Now())
	if tracked.Status != device.Offline {
		t.Fatalf("device still online after %d misses", tracked.Misses)
	}
	events := drainEvents(m)
	if len(events) != 1 || events[0].Kind != EventLeave {
		t.Fatalf("expected exactly one leave event, got %+v", events)
	}
	if tracked.LatencyMS >= 0 {
		t.Errorf("stale latency %v kept on an offline device", tracked.LatencyMS)
	}
}

func TestReconcileResetsMissesOnSighting(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	tracked.Misses = 1

	startedAt := time.Now()
	tracked.LastSeen = startedAt.Add(time.Millisecond)
	m.reconcile(startedAt)

	if tracked.Misses != 0 {
		t.Errorf("Misses = %d, want 0", tracked.Misses)
	}
	if tracked.Status != device.Online {
		t.Error("device marked offline despite being seen during the sweep")
	}
}

// This machine never answers its own ARP requests, so it must be exempt from
// the miss counter or it would immediately report itself as disconnected.
func TestReconcileSkipsSelf(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	self := trackDevice(m, &device.Device{
		IP: selfIP, MAC: selfMAC, Status: device.Online, IsSelf: true,
		LastSeen: time.Now().Add(-time.Hour),
	})

	for i := 0; i < 5; i++ {
		m.reconcile(time.Now())
	}
	if self.Status != device.Online || self.Misses != 0 {
		t.Errorf("self was aged out: status=%v misses=%d", self.Status, self.Misses)
	}
}

func TestReconcileForgetsLongGoneDevices(t *testing.T) {
	cfg := fastConfig()
	cfg.ForgetOffline = time.Minute
	m, _, _ := newTestMonitor(cfg)
	gone := trackDevice(m, &device.Device{
		IP: peerIP, MAC: peerMAC, Status: device.Offline,
		LastSeen: time.Now().Add(-2 * time.Minute),
	})
	key := gone.Key()
	m.pendingName[key] = time.Now()
	m.nextPing[key] = time.Now()

	m.reconcile(time.Now())

	if _, still := m.devices[key]; still {
		t.Error("long-offline device was not forgotten")
	}
	// Bookkeeping maps must be cleaned up too, or they leak on a network
	// where phones cycle randomized MACs.
	if _, leaked := m.pendingName[key]; leaked {
		t.Error("pendingName entry leaked")
	}
	if _, leaked := m.nextPing[key]; leaked {
		t.Error("nextPing entry leaked")
	}
}

func TestReconcileKeepsOfflineDeviceWhenForgetDisabled(t *testing.T) {
	cfg := fastConfig()
	cfg.ForgetOffline = 0
	m, _, _ := newTestMonitor(cfg)
	kept := trackDevice(m, &device.Device{
		IP: peerIP, MAC: peerMAC, Status: device.Offline,
		LastSeen: time.Now().Add(-24 * time.Hour),
	})

	m.reconcile(time.Now())

	if _, still := m.devices[kept.Key()]; !still {
		t.Error("device forgotten despite ForgetOffline being disabled")
	}
}

func TestSnapshotSortedNumericallyByIP(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	for _, addr := range []string{"192.168.18.20", "192.168.18.3", "192.168.18.11"} {
		trackDevice(m, &device.Device{IP: netip.MustParseAddr(addr)})
	}
	got := m.snapshot()
	want := []string{"192.168.18.3", "192.168.18.11", "192.168.18.20"}
	for i, addr := range want {
		if got[i].IP.String() != addr {
			t.Fatalf("snapshot[%d] = %s, want %s (numeric order, not lexical)", i, got[i].IP, addr)
		}
	}
}

// emit must never block the state machine, even with nobody draining events.
func TestEmitDoesNotBlockWhenLogIsFull(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	done := make(chan struct{})
	go func() {
		for i := 0; i < cap(m.events)+100; i++ {
			m.emit(Event{Kind: EventInfo, Text: "overflow"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("emit blocked once the event channel filled up")
	}
}

func TestObserveEmitsJoinForNewDevice(t *testing.T) {
	m, scanner, prober := newTestMonitor(fastConfig())
	prober.SetPing(probe.PingResult{LatencyMS: 0.4, TTL: 128}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	scanner.Emit(scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})
	joined := awaitEvent(t, m.Events(), EventJoin)

	if joined.Device.IP != peerIP {
		t.Errorf("joined device IP = %s, want %s", joined.Device.IP, peerIP)
	}
}

// A returning device must produce a fresh join, not be silently revived.
func TestObserveEmitsJoinWhenOfflineDeviceReturns(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	trackDevice(m, &device.Device{
		IP: peerIP, MAC: peerMAC, Status: device.Offline,
		LastSeen: time.Now().Add(-time.Hour),
	})

	m.observe(context.Background(), scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})

	events := drainEvents(m)
	if len(events) != 1 || events[0].Kind != EventJoin {
		t.Fatalf("expected a join event on return, got %+v", events)
	}
}

// A device already known and online is only refreshed; re-announcing it would
// spam the log, since chatty hosts ARP constantly.
func TestObserveIsSilentForKnownOnlineDevice(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	trackDevice(m, onlinePeer())

	m.observe(context.Background(), scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})

	if events := drainEvents(m); len(events) != 0 {
		t.Errorf("expected no events for a known online device, got %+v", events)
	}
}

// The deep scan costs tens of seconds, so it must run once per device and
// never again - not on later sightings, and not even when the device leaves
// and rejoins.
func TestDeepScanRunsOncePerDevice(t *testing.T) {
	m, _, prober := newTestMonitor(fastConfig())
	prober.SetDeepScan(probe.Result{OpenPorts: []device.Port{{Number: 445, Name: "microsoft-ds"}}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m.observe(ctx, scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})
	waitForDeepScans(t, prober, 1)
	m.applyProbe(awaitDeepResult(t, m))

	tracked := m.devices[(&device.Device{IP: peerIP, MAC: peerMAC}).Key()]
	if !tracked.DeepScanned {
		t.Fatal("device not marked as scanned after the deep scan completed")
	}

	// Routine re-sightings, then a full leave-and-rejoin.
	for i := 0; i < 3; i++ {
		m.observe(ctx, scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})
	}
	tracked.Status = device.Offline
	m.observe(ctx, scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})

	// Give any erroneous extra scan a chance to show up before asserting.
	time.Sleep(50 * time.Millisecond)
	if _, _, deepScans := prober.Counts(); deepScans != 1 {
		t.Errorf("deep scan ran %d times, want exactly 1", deepScans)
	}
}

func waitForDeepScans(t *testing.T, prober *mocks.Prober, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, deepScans := prober.Counts(); deepScans >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	_, _, deepScans := prober.Counts()
	t.Fatalf("expected %d deep scans, saw %d", want, deepScans)
}

// awaitDeepResult picks the deep-scan report out of the probe stream, which
// also carries ping and hostname results.
func awaitDeepResult(t *testing.T, m *Monitor) probeResult {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case result := <-m.probes:
			if result.deepDone {
				return result
			}
		case <-deadline:
			t.Fatal("no deep scan result arrived")
		}
	}
}

func TestDeepScanSkippedWhenUnavailable(t *testing.T) {
	m, _, prober := newTestMonitor(fastConfig())
	// A prober with no configured deep scan reports it unavailable.
	m.observe(context.Background(), scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})

	if _, _, deepScans := prober.Counts(); deepScans != 0 {
		t.Errorf("deep scan ran %d times despite being unavailable", deepScans)
	}
}

func TestDeepScanSkippedWhenDisabled(t *testing.T) {
	cfg := fastConfig()
	cfg.DeepScanEnabled = false
	m, _, prober := newTestMonitor(cfg)
	prober.SetDeepScan(probe.Result{}, nil)

	m.observe(context.Background(), scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})

	if _, _, deepScans := prober.Counts(); deepScans != 0 {
		t.Errorf("deep scan ran %d times despite -no-deep-scan", deepScans)
	}
}

// Passive ARP sightings arrive in bursts; without the throttle each one would
// spawn its own ping goroutine.
func TestPingIsThrottledBetweenSweeps(t *testing.T) {
	m, _, prober := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	tracked.Hostname = "known" // keep the hostname probe out of the counts

	ctx := context.Background()
	for i := 0; i < 5; i++ {
		m.enrich(ctx, tracked, enrichRoutine)
	}
	waitForPings(t, prober, 1)

	if pings, _, _ := prober.Counts(); pings != 1 {
		t.Errorf("ping ran %d times across a burst, want 1", pings)
	}
}

// A brand-new device must be pinged immediately, or its row would show no
// latency until the throttle window elapsed.
func TestArrivalBypassesPingThrottle(t *testing.T) {
	m, _, prober := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	tracked.Hostname = "known"

	ctx := context.Background()
	m.enrich(ctx, tracked, enrichRoutine)
	waitForPings(t, prober, 1)
	m.enrich(ctx, tracked, enrichArrival)
	waitForPings(t, prober, 2)
}

func waitForPings(t *testing.T, prober *mocks.Prober, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pings, _, _ := prober.Counts(); pings >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	pings, _, _ := prober.Counts()
	t.Fatalf("expected %d pings, saw %d", want, pings)
}

func TestApplyProbeRecordsPingHostnameAndPorts(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	key := tracked.Key()
	hostname := probe.NameResult{Name: "desktop", Source: device.NameSourceNetBIOS}

	m.applyProbe(probeResult{key: key, ping: &probe.PingResult{LatencyMS: 0.5, TTL: 128}})
	m.applyProbe(probeResult{key: key, hostname: &hostname})
	m.applyProbe(probeResult{
		key:      key,
		deepDone: true,
		deep:     &probe.Result{OS: "Windows 11", OpenPorts: []device.Port{{Number: 445}}},
	})

	if tracked.LatencyMS != 0.5 || tracked.TTL != 128 {
		t.Errorf("ping not applied: latency=%v ttl=%d", tracked.LatencyMS, tracked.TTL)
	}
	if tracked.Hostname != hostname.Name {
		t.Errorf("Hostname = %q, want %q", tracked.Hostname, hostname.Name)
	}
	if tracked.OSGuess != "Windows 11" || len(tracked.OpenPorts) != 1 {
		t.Errorf("deep scan not applied: os=%q ports=%+v", tracked.OSGuess, tracked.OpenPorts)
	}
	if !tracked.DeepScanned || tracked.DeepRunning {
		t.Error("deep scan bookkeeping not settled")
	}
}

// A ping that reports TTL 0 came from the unprivileged socket, which cannot
// see it; that must not overwrite a TTL we already learned.
func TestApplyProbeKeepsKnownTTLWhenReplyHasNone(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	tracked.TTL = 64

	m.applyProbe(probeResult{key: tracked.Key(), ping: &probe.PingResult{LatencyMS: 1, TTL: 0}})

	if tracked.TTL != 64 {
		t.Errorf("TTL = %d, want the previously learned 64", tracked.TTL)
	}
}

func TestApplyProbeIgnoresForgottenDevice(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	// Must not panic when a probe outlives the device it was launched for.
	m.applyProbe(probeResult{key: "de:ad:be:ef:00:01", ping: &probe.PingResult{LatencyMS: 1}})
}

func TestRunReportsSweepFailure(t *testing.T) {
	cfg := fastConfig()
	cfg.SweepInterval = 20 * time.Millisecond
	m, scanner, _ := newTestMonitor(cfg)
	scanner.FailSweep(errors.New("socket closed"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	failure := awaitEvent(t, m.Events(), EventError)
	if failure.Text == "" {
		t.Error("sweep failure reported with no explanation")
	}
}

func TestRunStopsWhenSightingsClose(t *testing.T) {
	m, scanner, _ := newTestMonitor(fastConfig())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()

	scanner.CloseSightings()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run returned %v, want nil when the stream ends", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after the sighting stream closed")
	}
}

func TestDevicesSnapshotIncludesSelf(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, d := range m.Devices(ctx) {
			if d.IsSelf && d.IP == selfIP {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("this machine never appeared in the device table")
}

func TestDevicesReturnsNilOnCancelledContext(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := m.Devices(ctx); got != nil {
		t.Errorf("Devices = %+v, want nil for a cancelled context", got)
	}
}

// A silently failing latency probe is indistinguishable from a device that
// hasn't been measured yet, so the first failure must reach the log.
func TestPingFailureIsReportedOnce(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	failure := fmt.Errorf("%w: no usable ICMP socket", probe.ErrUnusable)

	for i := 0; i < 4; i++ {
		m.applyProbe(probeResult{key: tracked.Key(), pingErr: failure})
	}

	events := drainEvents(m)
	if len(events) != 1 {
		t.Fatalf("got %d events for repeated ping failures, want exactly 1", len(events))
	}
	if events[0].Kind != EventError {
		t.Errorf("event kind = %v, want EventError", events[0].Kind)
	}
	if !strings.Contains(events[0].Text, failure.Error()) {
		t.Errorf("event text %q does not carry the underlying error", events[0].Text)
	}
}

// Regression: an echo that went unanswered used to be reported as a broken
// probe. Most networks hold at least one host that never replies to ICMP, so
// this fired on a healthy run - and, being reported only once, it spent the
// warning that a genuinely dead socket needed.
func TestUnansweredPingIsNotReportedAsFailure(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	timeout := errors.New("read ip 0.0.0.0: raw-read ip4 0.0.0.0: i/o timeout")

	m.applyProbe(probeResult{key: tracked.Key(), pingErr: timeout})
	if events := drainEvents(m); len(events) != 0 {
		t.Fatalf("an unanswered echo produced %+v", events)
	}

	// The one report it never used must still be available afterwards.
	m.applyProbe(probeResult{key: tracked.Key(),
		pingErr: fmt.Errorf("%w: no usable ICMP socket", probe.ErrUnusable)})
	if events := drainEvents(m); len(events) != 1 {
		t.Errorf("a genuinely unusable probe produced %d events, want 1", len(events))
	}
}

// Silence from every device is the one case where unanswered echoes are worth
// reporting: the probe is reaching nobody.
func TestTotalPingSilenceIsReportedOnce(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	timeout := errors.New("i/o timeout")

	for i := 0; i < silentPingLimit-1; i++ {
		m.applyProbe(probeResult{key: tracked.Key(), pingErr: timeout})
	}
	if events := drainEvents(m); len(events) != 0 {
		t.Fatalf("reported after %d unanswered echoes, too eager: %+v", silentPingLimit-1, events)
	}

	for i := 0; i < 20; i++ {
		m.applyProbe(probeResult{key: tracked.Key(), pingErr: timeout})
	}
	events := drainEvents(m)
	if len(events) != 1 {
		t.Fatalf("total silence produced %d events, want exactly 1", len(events))
	}
	if !strings.Contains(events[0].Text, "answering ICMP") {
		t.Errorf("event text = %q, want it to name the symptom", events[0].Text)
	}
}

// One answer proves the probe works, so the firewalled hosts around it are
// the network's business, not ours.
func TestSilenceIsNotReportedOnceAnyDeviceAnswers(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())

	m.applyProbe(probeResult{key: tracked.Key(), ping: &probe.PingResult{LatencyMS: 1.2}})
	for i := 0; i < 50; i++ {
		m.applyProbe(probeResult{key: tracked.Key(), pingErr: errors.New("i/o timeout")})
	}

	if events := drainEvents(m); len(events) != 0 {
		t.Errorf("unanswered echoes were reported despite a working probe: %+v", events)
	}
}

func TestSuccessfulPingReportsNothing(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())

	m.applyProbe(probeResult{key: tracked.Key(), ping: &probe.PingResult{LatencyMS: 1.2}})

	if events := drainEvents(m); len(events) != 0 {
		t.Errorf("a successful ping produced events: %+v", events)
	}
}

// wiredPeer has a burned-in MAC, so the link heuristic has to reach the
// latency samples instead of settling the question from the address.
func wiredPeer() *device.Device {
	return &device.Device{
		IP:        peerIP,
		MAC:       net.HardwareAddr{0x30, 0x56, 0x0f, 0x1d, 0x1c, 0x4f},
		Status:    device.Online,
		LastSeen:  time.Now().Add(-time.Minute),
		LatencyMS: -1,
	}
}

// One sample cannot establish a link type, so applyProbe has to accumulate
// them rather than only keeping the latest.
func TestApplyProbeAccumulatesLatencySamples(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, wiredPeer())

	for _, sample := range []float64{0.19, 0.3, 0.24} {
		m.applyProbe(probeResult{key: tracked.Key(), ping: &probe.PingResult{LatencyMS: sample}})
	}

	if got := tracked.Connection(); got != device.ConnEthernet {
		t.Errorf("Connection = %q after three steady sub-millisecond samples, want %q",
			got, device.ConnEthernet)
	}
}

// A device that returns may be on a different link, so going offline has to
// clear the history the heuristic reasons over.
func TestGoingOfflineForgetsLatencyHistory(t *testing.T) {
	cfg := fastConfig()
	cfg.MissThreshold = 1
	m, _, _ := newTestMonitor(cfg)
	tracked := trackDevice(m, wiredPeer())
	for _, sample := range []float64{0.19, 0.3, 0.24} {
		m.applyProbe(probeResult{key: tracked.Key(), ping: &probe.PingResult{LatencyMS: sample}})
	}

	m.reconcile(time.Now())

	if tracked.Status != device.Offline {
		t.Fatalf("Status = %v, want offline", tracked.Status)
	}
	if got := tracked.Connection(); got != device.ConnUnknown {
		t.Errorf("Connection = %q while offline, want %q", got, device.ConnUnknown)
	}
	if tracked.LatencyMS >= 0 {
		t.Errorf("LatencyMS = %v while offline, want a negative unknown", tracked.LatencyMS)
	}
}

// Measuring from a wireless interface puts our own radio's jitter into every
// sample, which the device has to know to avoid claiming a wired link.
func TestObservedDevicesInheritWirelessObserver(t *testing.T) {
	wirelessIface := *testIface
	wirelessIface.Wireless = true
	m := New(&wirelessIface, mocks.NewScanner(16), mocks.NewProber(), fastConfig())

	m.observe(context.Background(), scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})

	tracked := m.devices[(&device.Device{IP: peerIP, MAC: peerMAC}).Key()]
	if tracked == nil {
		t.Fatal("sighting did not create a device")
	}
	if !tracked.LocalWireless {
		t.Error("device does not know it was observed from a wireless interface")
	}
}

// The answering protocol has to survive the trip from the probe goroutine to
// the device record, or the OS inference downstream never sees it.
func TestApplyHostnameRecordsTheAnsweringSource(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())

	m.applyProbe(probeResult{
		key:      tracked.Key(),
		hostname: &probe.NameResult{Name: "DESKTOP", Source: device.NameSourceNetBIOS},
	})

	if tracked.NameSource != device.NameSourceNetBIOS {
		t.Errorf("NameSource = %q, want NetBIOS", tracked.NameSource)
	}
	// A host that answers NetBIOS but never answered a ping still gets an OS
	// family out of it.
	if got := tracked.OSFamily(); got != "Windows?" {
		t.Errorf("OSFamily = %q, want Windows?", got)
	}
}

// An empty reply must not overwrite a source we already have, the same way it
// must not overwrite the name.
func TestApplyHostnameIgnoresAnUnansweredQuery(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	tracked := trackDevice(m, onlinePeer())
	tracked.Hostname, tracked.NameSource = "known", device.NameSourceMDNS

	m.applyProbe(probeResult{key: tracked.Key(), hostname: &probe.NameResult{}})

	if tracked.Hostname != "known" || tracked.NameSource != device.NameSourceMDNS {
		t.Errorf("empty reply clobbered name %q from %q", tracked.Hostname, tracked.NameSource)
	}
}
