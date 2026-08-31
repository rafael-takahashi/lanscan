package monitor

import (
	"context"
	"net/netip"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/probe"
	"github.com/rafael-takahashi/lanscan/internal/scan"
)

// Scanner is the host-discovery behaviour the monitor depends on. It is an
// interface so the state machine can be driven by a fake in tests; the real
// implementation needs a raw socket and therefore root privileges.
type Scanner interface {
	Sightings() <-chan scan.Sighting
	Listen(ctx context.Context) error
	Sweep(ctx context.Context, targets []netip.Addr, spacing time.Duration) error
}

// Prober is the per-device enrichment the monitor depends on. Same reasoning
// as Scanner: pings and nmap runs must be substitutable in tests.
type Prober interface {
	Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (probe.PingResult, error)
	Hostname(ctx context.Context, ip netip.Addr, timeout time.Duration) probe.NameResult
	DeepScan(ctx context.Context, ip netip.Addr) (probe.Result, error)
	DeepScanAvailable() bool
}
