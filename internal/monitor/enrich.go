package monitor

import (
	"context"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/probe"
)

// enrichMode distinguishes a device we have just met from one we are merely
// refreshing. Arrival bypasses the ping throttle, because a new row showing no
// latency until the next window would look broken.
type enrichMode int

const (
	enrichRoutine enrichMode = iota
	enrichArrival
)

// probeResult is an enrichment reported back by a worker goroutine.
type probeResult struct {
	key      string
	ping     *probe.PingResult
	pingErr  error
	hostname *probe.NameResult
	deep     *probe.Result
	deepDone bool
}

func (m *Monitor) enrich(ctx context.Context, target *device.Device, mode enrichMode) {
	if mode == enrichArrival {
		m.scheduleDeepScan(ctx, target)
	} else if !m.watching(target.Key()) {
		// Recurring enrichment is the whole recurring cost of the probes, so it
		// is what the watch list rations. Arrival probes still run for every
		// device: the columns they fill - name, type, OS, ports - are what a
		// watch list is chosen from, and gating them would leave the user
		// picking blind.
		return
	}
	m.schedulePing(ctx, target, mode)
	m.scheduleHostname(ctx, target)
}

func (m *Monitor) schedulePing(ctx context.Context, target *device.Device, mode enrichMode) {
	key, ip, now := target.Key(), target.IP, time.Now()
	if mode != enrichArrival && now.Before(m.nextPing[key]) {
		return
	}
	m.nextPing[key] = now.Add(m.cfg.SweepInterval)
	go func() {
		probeCtx, cancel := context.WithTimeout(ctx, m.cfg.ProbeTimeout)
		defer cancel()
		result, err := m.prober.Ping(probeCtx, ip, m.cfg.ProbeTimeout)
		if err != nil {
			m.report(ctx, probeResult{key: key, pingErr: err})
			return
		}
		m.report(ctx, probeResult{key: key, ping: &result})
	}()
}

func (m *Monitor) scheduleHostname(ctx context.Context, target *device.Device) {
	key, ip := target.Key(), target.IP
	if target.Hostname != "" || time.Now().Before(m.pendingName[key]) {
		return
	}
	m.pendingName[key] = time.Now().Add(m.cfg.HostnameRetry)
	go func() {
		name := m.prober.Hostname(ctx, ip, m.cfg.ProbeTimeout)
		m.report(ctx, probeResult{key: key, hostname: &name})
	}()
}

func (m *Monitor) scheduleDeepScan(ctx context.Context, target *device.Device) {
	if target.DeepScanned || target.DeepRunning || !m.deepScanUsable() {
		return
	}
	key, ip := target.Key(), target.IP
	target.DeepRunning = true
	go func() {
		scanCtx, cancel := context.WithTimeout(ctx, m.cfg.DeepScanTimeout)
		defer cancel()
		result, err := m.prober.DeepScan(scanCtx, ip)
		reported := probeResult{key: key, deepDone: true}
		if err == nil {
			reported.deep = &result
		}
		m.report(ctx, reported)
	}()
}

func (m *Monitor) deepScanUsable() bool {
	return m.cfg.DeepScanEnabled && m.prober.DeepScanAvailable()
}

func (m *Monitor) report(ctx context.Context, result probeResult) {
	select {
	case m.probes <- result:
	case <-ctx.Done():
	}
}

func (m *Monitor) applyProbe(result probeResult) {
	target, tracked := m.devices[result.key]
	if !tracked {
		return
	}
	applyPing(target, result.ping)
	m.trackPing(result)
	m.applyHostname(target, result)
	m.applyDeepScan(target, result)
}

// silentPingLimit is how many unanswered echoes, with no answer ever received,
// count as evidence against the probe rather than against the hosts. A handful
// of firewalled devices is ordinary; a network where nothing at all replies is
// the case the log line exists for.
const silentPingLimit = 8

// trackPing decides whether a ping failure is worth a log line. An unanswered
// echo is an ordinary property of a firewalled or sleeping host, so reporting
// one would cry wolf and spend the single report a dead socket needs; but
// silence from every device, with no answer ever received, is the symptom this
// warning exists for.
func (m *Monitor) trackPing(result probeResult) {
	if result.ping != nil {
		m.pingAnswered = true
		return
	}
	if result.pingErr == nil {
		return
	}
	if probe.Unusable(result.pingErr) {
		m.reportPingFailure("latency probe unusable, LINK/LAT will stay empty: " + result.pingErr.Error())
		return
	}
	m.pingsUnanswered++
	if !m.pingAnswered && m.pingsUnanswered >= silentPingLimit {
		m.reportPingFailure("no device is answering ICMP, LINK/LAT will stay empty: " + result.pingErr.Error())
	}
}

// reportPingFailure emits the diagnosis once. Repeating it every sweep would
// drown the log, and the condition it describes does not change on its own.
func (m *Monitor) reportPingFailure(text string) {
	if m.pingFailureReported {
		return
	}
	m.pingFailureReported = true
	m.emit(Event{Kind: EventError, At: time.Now(), Text: text})
}

func applyPing(target *device.Device, ping *probe.PingResult) {
	if ping == nil {
		return
	}
	target.LatencyMS = ping.LatencyMS
	target.RecordLatency(ping.LatencyMS)
	if ping.TTL > 0 {
		target.TTL = ping.TTL
	}
}

func (m *Monitor) applyHostname(target *device.Device, result probeResult) {
	if result.hostname == nil || result.hostname.Name == "" {
		return
	}
	target.Hostname = result.hostname.Name
	target.NameSource = result.hostname.Source
	delete(m.pendingName, result.key)
}

func (m *Monitor) applyDeepScan(target *device.Device, result probeResult) {
	if result.deepDone {
		target.DeepRunning = false
		target.DeepScanned = true
	}
	if result.deep == nil {
		return
	}
	target.OpenPorts = result.deep.OpenPorts
	if result.deep.OS != "" {
		target.OSGuess = result.deep.OS
	}
	if target.Hostname == "" && result.deep.Hostname != "" {
		target.Hostname = result.deep.Hostname
	}
	if kind := target.Type(); kind != "" {
		m.emit(Event{Kind: EventInfo, At: time.Now(),
			Text: target.IP.String() + " identified as " + kind})
	}
}
