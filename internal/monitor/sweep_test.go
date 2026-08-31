package monitor

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/mocks"
	"github.com/rafael-takahashi/lanscan/internal/netif"
)

func ifaceWithPrefix(prefix string) *netif.Iface {
	return &netif.Iface{
		Interface: &net.Interface{Name: "test0", HardwareAddr: selfMAC},
		Self:      selfIP,
		Prefix:    netip.MustParsePrefix(prefix),
	}
}

func contains(addrs []netip.Addr, want netip.Addr) bool {
	for _, addr := range addrs {
		if addr == want {
			return true
		}
	}
	return false
}

// The point of the split: presence costs the same whatever the subnet is, so
// every known device is asked on every tick even on a /16 that would take
// minutes to walk end to end.
func TestSweepAsksEveryKnownDeviceRegardlessOfSubnetSize(t *testing.T) {
	cfg := fastConfig()
	m := New(ifaceWithPrefix("172.16.0.0/16"), mocks.NewScanner(1), mocks.NewProber(), cfg)
	far := netip.MustParseAddr("172.16.250.9") // deep in the range, walked last
	trackDevice(m, &device.Device{IP: far, Status: device.Online})
	trackDevice(m, onlinePeer())

	targets := m.sweepTargets()

	for _, want := range []netip.Addr{far, peerIP} {
		if !contains(targets, want) {
			t.Errorf("%s was not asked on the first tick", want)
		}
	}
	// And the walk is still rationed: a full /16 is 65534 addresses.
	if len(targets) > m.discoveryBatch()+len(m.devices) {
		t.Errorf("sweep asked %d addresses, want the discovery budget plus the known devices", len(targets))
	}
}

// A sweep's cost must be bounded by the budget, not by the prefix, or the
// sweep outlasts the interval and the whole schedule collapses.
func TestDiscoveryIsBoundedByTheBudget(t *testing.T) {
	cfg := fastConfig()
	cfg.RequestSpacing = 2 * time.Millisecond
	cfg.DiscoveryBudget = time.Second
	m := New(ifaceWithPrefix("172.16.0.0/16"), mocks.NewScanner(1), mocks.NewProber(), cfg)

	slice := m.discoverySlice()

	if want := 500; len(slice) != want {
		t.Fatalf("discovery slice = %d addresses, want %d", len(slice), want)
	}
	if spent := time.Duration(len(slice)) * cfg.RequestSpacing; spent > cfg.DiscoveryBudget {
		t.Errorf("a slice takes %s to send, over the %s budget", spent, cfg.DiscoveryBudget)
	}
}

// The walk is a cursor, not a restart: consecutive ticks must cover new ground
// and then wrap, or the far end of a large subnet is never asked at all.
func TestDiscoveryWalksForwardAndWraps(t *testing.T) {
	cfg := fastConfig()
	cfg.DiscoveryBudget = 14 * time.Millisecond // 7 addresses per tick
	m := New(ifaceWithPrefix("192.168.18.0/28"), mocks.NewScanner(1), mocks.NewProber(), cfg)

	first := m.discoverySlice()  // .1 - .7
	second := m.discoverySlice() // .8 - .14, the end of the range
	third := m.discoverySlice()

	if first[0] != netip.MustParseAddr("192.168.18.1") {
		t.Errorf("walk started at %s, want .1", first[0])
	}
	if second[0] != netip.MustParseAddr("192.168.18.8") {
		t.Errorf("second tick resumed at %s, want .8", second[0])
	}
	if last := second[len(second)-1]; last != netip.MustParseAddr("192.168.18.14") {
		t.Errorf("second tick ended at %s, want .14", last)
	}
	if third[0] != netip.MustParseAddr("192.168.18.1") {
		t.Errorf("after a full pass the walk resumed at %s, want .1", third[0])
	}
}

// A slice that runs off the end continues from the start rather than
// returning short: the budget buys the same number of addresses every tick,
// wherever in the range the cursor happens to sit.
func TestDiscoverySliceStraddlesTheEndOfTheRange(t *testing.T) {
	cfg := fastConfig()
	cfg.DiscoveryBudget = 10 * time.Millisecond // 5 addresses per tick
	m := New(ifaceWithPrefix("192.168.18.0/28"), mocks.NewScanner(1), mocks.NewProber(), cfg)

	m.discoverySlice() // .1 - .5
	m.discoverySlice() // .6 - .10
	straddling := m.discoverySlice()

	want := []string{"192.168.18.11", "192.168.18.12", "192.168.18.13", "192.168.18.14", "192.168.18.1"}
	if len(straddling) != len(want) {
		t.Fatalf("slice = %v, want %d addresses", straddling, len(want))
	}
	for i, addr := range want {
		if straddling[i] != netip.MustParseAddr(addr) {
			t.Errorf("slice[%d] = %s, want %s", i, straddling[i], addr)
		}
	}
}

// A known device inside the current slice would otherwise be asked twice in
// one tick, doubling its share of a budget meant for unexplored addresses.
func TestSweepDoesNotAskTheSameAddressTwice(t *testing.T) {
	m, _, _ := newTestMonitor(fastConfig())
	trackDevice(m, onlinePeer()) // .5, well inside the first slice

	targets := m.sweepTargets()

	seen := map[netip.Addr]int{}
	for _, addr := range targets {
		seen[addr]++
	}
	if seen[peerIP] != 1 {
		t.Errorf("%s asked %d times in one sweep, want once", peerIP, seen[peerIP])
	}
}

// Regression: sweeps were fired on every tick with no check that the previous
// one had finished. On a wide subnet, or with -interval below the sweep's own
// duration, that put several writers on one ARP socket and multiplied exactly
// the broadcast burst the request spacing exists to prevent.
func TestOverlappingSweepsAreSkippedAndReportedOnce(t *testing.T) {
	m, scanner, _ := newTestMonitor(fastConfig())
	ctx := context.Background()

	m.startSweep(ctx)
	awaitSweeps(t, scanner, 1)
	for i := 0; i < 5; i++ {
		m.startSweep(ctx) // the first is still in flight
	}

	if got := scanner.SweepCount(); got != 1 {
		t.Errorf("%d sweeps ran concurrently, want 1", got)
	}
	events := drainEvents(m)
	if len(events) != 1 || events[0].Kind != EventInfo {
		t.Fatalf("skipped ticks produced %+v, want one info event", events)
	}

	// Once the sweep reports back, the next tick may proceed.
	m.sweeping = false
	m.startSweep(ctx)
	awaitSweeps(t, scanner, 2)
}

// awaitSweeps waits for the scanner to record n sweeps, which happens on the
// sweep's own goroutine.
func awaitSweeps(t *testing.T, scanner *mocks.Scanner, n int) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		if scanner.SweepCount() >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("only %d sweeps ran, want %d", scanner.SweepCount(), n)
}

// A failed sweep still has to release the guard, or one socket error stops
// sweeping for the rest of the session.
func TestFailedSweepReleasesTheGuard(t *testing.T) {
	cfg := fastConfig()
	cfg.ReplyGrace = time.Millisecond
	m, scanner, _ := newTestMonitor(cfg)
	scanner.FailSweep(errors.New("socket closed"))
	ctx := context.Background()

	m.startSweep(ctx)
	outcome := <-m.sweepDone

	if outcome.completed {
		t.Error("a failed sweep reported itself as completed")
	}
	// reconcile must not run for a sweep that never asked anything: the
	// devices did not stay silent, we never spoke.
	tracked := trackDevice(m, onlinePeer())
	m.sweeping = false
	if tracked.Misses != 0 {
		t.Errorf("Misses = %d after a failed sweep, want 0", tracked.Misses)
	}
}

// The sweep the monitor actually hands the scanner must carry the known
// devices, end to end through Run rather than through the helper alone.
func TestRunSweepsKnownDevices(t *testing.T) {
	cfg := fastConfig()
	cfg.SweepInterval = 10 * time.Millisecond
	cfg.ReplyGrace = time.Millisecond
	m, scanner, _ := newTestMonitor(cfg)
	trackDevice(m, onlinePeer())

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	go m.Run(ctx)

	deadline := time.After(time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("no sweep carried the known device")
		default:
		}
		for _, targets := range scanner.SweptTargets() {
			if contains(targets, peerIP) {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The rationed walk has one cost, and a large subnet is where it bites: a
// silent, never-seen device can take a full pass to be found. Saying so at
// startup is cheaper than leaving the user to wonder.
func TestLargeSubnetAnnouncesItsDiscoveryPass(t *testing.T) {
	cfg := fastConfig()
	cfg.SweepInterval = 10 * time.Second
	m := New(ifaceWithPrefix("172.16.0.0/16"), mocks.NewScanner(1), mocks.NewProber(), cfg)

	if pass := m.discoveryPass(); pass < 20*time.Minute {
		t.Errorf("a /16 pass = %s, want tens of minutes at 500 addresses a tick", pass)
	}
	if notice := m.discoveryNotice(); notice == "" {
		t.Error("a /16 announced no discovery notice")
	}

	// A /24 finishes inside one tick, so the notice would be noise.
	small, _, _ := newTestMonitor(cfg)
	if notice := small.discoveryNotice(); notice != "" {
		t.Errorf("a /24 announced %q, want silence", notice)
	}
}
