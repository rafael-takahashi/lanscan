package monitor

import (
	"time"

	"github.com/rafael-takahashi/lanscan/internal/probe"
)

type Config struct {
	SweepInterval time.Duration
	// MissThreshold is how many consecutive sweeps a device must be absent
	// from before we call it offline. Wi-Fi power saving makes devices skip
	// individual sweeps while very much still connected, so reacting to a
	// single miss produces a stream of false disconnect alerts.
	MissThreshold int
	// RequestSpacing paces the sweep's ARP requests.
	RequestSpacing time.Duration
	// DiscoveryBudget caps how long one tick may spend walking addresses we
	// have never heard from. Known devices are always asked in full; only the
	// walk is rationed, which is what makes a sweep cost the same on a /24 as
	// on a /16.
	DiscoveryBudget time.Duration
	// ReplyGrace is how long after the last request we keep counting replies
	// as belonging to that sweep.
	ReplyGrace time.Duration
	// ProbeTimeout bounds an individual ping or hostname lookup.
	ProbeTimeout time.Duration
	// HostnameRetry is how long to wait before trying again to name a device
	// we couldn't name. Devices often only start answering mDNS later.
	HostnameRetry time.Duration
	// DeepScanTimeout is generous because the deep scan is allowed minutes;
	// it must never be cut short by the ordinary probe timeout.
	DeepScanTimeout time.Duration
	DeepScanEnabled bool
	// ForgetOffline drops offline devices from the table after this long, so
	// phones cycling randomized MACs don't accumulate forever. Zero keeps
	// them indefinitely.
	ForgetOffline time.Duration
}

// DefaultConfig matches the pacing validated by hand against a home LAN.
func DefaultConfig() Config {
	return Config{
		SweepInterval:   10 * time.Second,
		MissThreshold:   2,
		RequestSpacing:  2 * time.Millisecond,
		DiscoveryBudget: time.Second,
		ReplyGrace:      2 * time.Second,
		ProbeTimeout:    2 * time.Second,
		HostnameRetry:   5 * time.Minute,
		DeepScanTimeout: 5 * time.Minute,
		DeepScanEnabled: true,
		ForgetOffline:   30 * time.Minute,
	}
}

func DefaultDeepScan() probe.DeepScan { return probe.DefaultDeepScan() }
