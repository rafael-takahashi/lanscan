package probe

import (
	"context"
	"net/netip"
	"time"
)

// Prober is the live implementation of the enrichment the monitor needs. It
// exists so the monitor can depend on behaviour rather than on package-level
// functions, which are impossible to substitute in tests.
type Prober struct {
	DeepScanner DeepScan
}

func NewProber(deepScanner DeepScan) Prober { return Prober{DeepScanner: deepScanner} }

func (p Prober) Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (PingResult, error) {
	return Ping(ctx, ip, timeout)
}

func (p Prober) Hostname(ctx context.Context, ip netip.Addr, timeout time.Duration) NameResult {
	return Hostname(ctx, ip, timeout)
}

func (p Prober) DeepScan(ctx context.Context, ip netip.Addr) (Result, error) {
	return p.DeepScanner.Run(ctx, ip)
}

func (p Prober) DeepScanAvailable() bool { return NmapAvailable() }
