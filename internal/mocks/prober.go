package mocks

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/probe"
)

// Prober is a substitute for monitor.Prober. Every result is configurable and
// every call is counted, so tests can assert on scheduling as well as effect.
type Prober struct {
	mu sync.Mutex

	pingResult probe.PingResult
	pingErr    error
	hostname   probe.NameResult
	deepResult probe.Result
	deepErr    error
	deepReady  bool

	pings     int
	hostnames int
	deepScans int

	// Per-address counts, for the tests that care which device was probed
	// rather than how many probes ran - scoping probes to a watch list is only
	// observable per device.
	pingsBy     map[netip.Addr]int
	hostnamesBy map[netip.Addr]int
}

func NewProber() *Prober {
	return &Prober{pingsBy: map[netip.Addr]int{}, hostnamesBy: map[netip.Addr]int{}}
}

func (p *Prober) Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (probe.PingResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pings++
	p.pingsBy[ip]++
	return p.pingResult, p.pingErr
}

func (p *Prober) Hostname(ctx context.Context, ip netip.Addr, timeout time.Duration) probe.NameResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hostnames++
	p.hostnamesBy[ip]++
	return p.hostname
}

func (p *Prober) DeepScan(ctx context.Context, ip netip.Addr) (probe.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deepScans++
	return p.deepResult, p.deepErr
}

func (p *Prober) DeepScanAvailable() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.deepReady
}

func (p *Prober) SetPing(result probe.PingResult, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pingResult, p.pingErr = result, err
}

// SetHostname stages a name with no particular source, for the many tests
// that care only that a name arrived.
func (p *Prober) SetHostname(name string) {
	p.SetHostnameFrom(name, device.NameSourceReverseDNS)
}

func (p *Prober) SetHostnameFrom(name string, source device.NameSource) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hostname = probe.NameResult{Name: name, Source: source}
}

func (p *Prober) SetDeepScan(result probe.Result, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deepResult, p.deepErr, p.deepReady = result, err, true
}

func (p *Prober) Counts() (pings, hostnames, deepScans int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pings, p.hostnames, p.deepScans
}

// CountsFor is Counts narrowed to one address.
func (p *Prober) CountsFor(ip netip.Addr) (pings, hostnames int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pingsBy[ip], p.hostnamesBy[ip]
}
