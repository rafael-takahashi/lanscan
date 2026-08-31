package monitor

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/probe"
	"github.com/rafael-takahashi/lanscan/internal/scan"
)

var (
	otherIP  = netip.MustParseAddr("192.168.18.6")
	otherMAC = net.HardwareAddr{0x02, 0x66, 0x77, 0x88, 0x99, 0xaa}
)

func namedDevice(ip netip.Addr, mac net.HardwareAddr) *device.Device {
	return &device.Device{
		IP:        ip,
		MAC:       mac,
		Status:    device.Online,
		Hostname:  "known", // keep hostname probes out of the ping counts
		LastSeen:  time.Now().Add(-time.Minute),
		LatencyMS: 12,
	}
}

// The default is no narrowing at all: until the user singles something out,
// every device is enriched exactly as it was before the watch list existed.
func TestEmptyWatchListEnrichesEveryDevice(t *testing.T) {
	m, _, prober := newTestMonitor(fastConfig())
	peer := trackDevice(m, namedDevice(peerIP, peerMAC))
	other := trackDevice(m, namedDevice(otherIP, otherMAC))

	ctx := context.Background()
	m.enrich(ctx, peer, enrichRoutine)
	m.enrich(ctx, other, enrichRoutine)
	waitForPings(t, prober, 2)

	for _, ip := range []netip.Addr{peerIP, otherIP} {
		if pings, _ := prober.CountsFor(ip); pings != 1 {
			t.Errorf("%s was pinged %d times, want 1", ip, pings)
		}
	}
}

// The saving the watch list exists for: an unwatched device stops costing a
// ping every interval and a hostname retry every few minutes.
func TestUnwatchedDeviceIsNotEnrichedAgain(t *testing.T) {
	m, _, prober := newTestMonitor(fastConfig())
	peer := trackDevice(m, namedDevice(peerIP, peerMAC))
	other := trackDevice(m, namedDevice(otherIP, otherMAC))
	other.Hostname = "" // it would keep retrying if it were watched
	m.watched = map[string]bool{peer.Key(): true}

	ctx := context.Background()
	for i := 0; i < 5; i++ {
		m.enrich(ctx, peer, enrichRoutine)
		m.enrich(ctx, other, enrichRoutine)
	}
	waitForPings(t, prober, 1)

	if pings, hostnames := prober.CountsFor(otherIP); pings != 0 || hostnames != 0 {
		t.Errorf("unwatched device drew %d pings and %d hostname lookups, want none",
			pings, hostnames)
	}
	if pings, _ := prober.CountsFor(peerIP); pings != 1 {
		t.Errorf("watched device was pinged %d times, want 1", pings)
	}
}

// Gating arrival too would leave the user choosing a watch list from rows with
// no name, type or OS - the very columns these probes fill.
func TestArrivalEnrichesEvenWhenUnwatched(t *testing.T) {
	m, _, prober := newTestMonitor(fastConfig())
	prober.SetDeepScan(probe.Result{}, nil)
	other := trackDevice(m, namedDevice(otherIP, otherMAC))
	other.Hostname = ""
	m.watched = map[string]bool{"some:other:device": true}

	m.enrich(context.Background(), other, enrichArrival)
	waitForPings(t, prober, 1)

	pings, hostnames := prober.CountsFor(otherIP)
	if pings != 1 || hostnames != 1 {
		t.Errorf("arrival gave %d pings and %d hostname lookups, want 1 of each",
			pings, hostnames)
	}
	waitForDeepScans(t, prober, 1)
}

// Watching a device already in the table must take effect on its next sighting,
// not only on devices that arrive afterwards.
func TestWatchingResumesEnrichment(t *testing.T) {
	m, _, prober := newTestMonitor(fastConfig())
	other := trackDevice(m, namedDevice(otherIP, otherMAC))
	m.watched = map[string]bool{"some:other:device": true}

	ctx := context.Background()
	m.enrich(ctx, other, enrichRoutine)
	if pings, _ := prober.CountsFor(otherIP); pings != 0 {
		t.Fatalf("unwatched device was pinged %d times before the change", pings)
	}

	m.watched = map[string]bool{other.Key(): true}
	m.enrich(ctx, other, enrichRoutine)
	waitForPings(t, prober, 1)
}

// The list reaches the state machine over a channel like every other input, so
// the goroutine that owns the device table stays the only writer.
//
// The interval has to be short enough for the ping throttle to expire between
// sightings, or the throttle alone would suppress the repeats and the gate
// would look like it worked without being consulted. Both a watched and an
// unwatched device are driven, so the assertion cannot be satisfied by nothing
// being probed at all.
func TestSetWatchedReachesTheStateMachine(t *testing.T) {
	cfg := fastConfig()
	cfg.SweepInterval = 20 * time.Millisecond
	cfg.ReplyGrace = time.Millisecond
	cfg.MissThreshold = 1000 // nothing may go offline and re-arrive
	m, scanner, prober := newTestMonitor(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	watchedKey := (&device.Device{IP: peerIP, MAC: peerMAC}).Key()
	m.SetWatched(ctx, map[string]bool{watchedKey: true})

	for i := 0; i < 6; i++ {
		scanner.Emit(scan.Sighting{IP: peerIP, MAC: peerMAC, At: time.Now()})
		scanner.Emit(scan.Sighting{IP: otherIP, MAC: otherMAC, At: time.Now()})
		time.Sleep(30 * time.Millisecond)
	}
	waitForPings(t, prober, 2)

	watched, _ := prober.CountsFor(peerIP)
	unwatched, _ := prober.CountsFor(otherIP)
	if watched < 2 {
		t.Errorf("watched device was pinged %d times, want repeats", watched)
	}
	if unwatched != 1 {
		t.Errorf("unwatched device was pinged %d times, want only its arrival", unwatched)
	}
}

// An unwatched device is still swept, so presence stays honest: the sweep costs
// one broadcast frame and is what the online/offline column is made of.
func TestUnwatchedDevicesAreStillSwept(t *testing.T) {
	m, scanner, _ := newTestMonitor(fastConfig())
	trackDevice(m, namedDevice(peerIP, peerMAC))
	trackDevice(m, namedDevice(otherIP, otherMAC))
	m.watched = map[string]bool{"aa:bb:cc:dd:ee:ff": true}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.startSweep(ctx)
	awaitSweeps(t, scanner, 1)

	swept := scanner.SweptTargets()[0]
	for _, ip := range []netip.Addr{peerIP, otherIP} {
		if !containsAddr(swept, ip) {
			t.Errorf("%s was left out of the sweep", ip)
		}
	}
}

func containsAddr(addrs []netip.Addr, want netip.Addr) bool {
	for _, addr := range addrs {
		if addr == want {
			return true
		}
	}
	return false
}
