package monitor

import (
	"context"
	"os"
	"sort"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/oui"
	"github.com/rafael-takahashi/lanscan/internal/scan"
)

// addSelf seeds the table with this machine, which never answers its own ARP
// requests and so would otherwise be invisible.
func (m *Monitor) addSelf() {
	now := time.Now()
	self := &device.Device{
		IP:        m.ifi.Self,
		MAC:       m.ifi.HardwareAddr,
		Vendor:    oui.Lookup(m.ifi.HardwareAddr),
		Status:    device.Online,
		FirstSeen: now,
		LastSeen:  now,
		LatencyMS: -1,
		IsSelf:    true,
	}
	if hostname, err := os.Hostname(); err == nil {
		self.Hostname = hostname
	}
	m.devices[self.Key()] = self
}

func (m *Monitor) observe(ctx context.Context, sighting scan.Sighting) {
	found, known := m.deviceFor(sighting)
	rejoined := known && found.Status == device.Offline

	found.IP = sighting.IP // a device may return on a new DHCP lease
	found.LastSeen = sighting.At
	found.Misses = 0
	found.Status = device.Online

	if known && !rejoined {
		m.enrich(ctx, found, enrichRoutine)
		return
	}
	if rejoined {
		found.FirstSeen = sighting.At
	}
	m.emit(Event{Kind: EventJoin, At: sighting.At, Device: *found})
	m.enrich(ctx, found, enrichArrival)
}

func (m *Monitor) deviceFor(sighting scan.Sighting) (*device.Device, bool) {
	key := (&device.Device{IP: sighting.IP, MAC: sighting.MAC}).Key()
	if found, known := m.devices[key]; known {
		return found, true
	}
	created := &device.Device{
		IP:            sighting.IP,
		MAC:           sighting.MAC,
		Vendor:        oui.Lookup(sighting.MAC),
		FirstSeen:     sighting.At,
		LatencyMS:     -1,
		IsGateway:     m.ifi.Gateway.IsValid() && sighting.IP == m.ifi.Gateway,
		LocalWireless: m.ifi.Wireless,
	}
	m.devices[key] = created
	return created, false
}

// reconcile ages out devices that didn't answer the sweep that began at
// startedAt.
func (m *Monitor) reconcile(startedAt time.Time) {
	now := time.Now()
	for key, tracked := range m.devices {
		if tracked.IsSelf {
			continue
		}
		if tracked.Status == device.Offline {
			m.forgetIfStale(key, tracked, now)
			continue
		}
		m.countMiss(tracked, startedAt, now)
	}
}

func (m *Monitor) countMiss(tracked *device.Device, startedAt, now time.Time) {
	if tracked.LastSeen.After(startedAt) {
		tracked.Misses = 0
		return
	}
	tracked.Misses++
	if tracked.Misses < m.cfg.MissThreshold {
		return
	}
	tracked.Status = device.Offline
	tracked.ForgetLatency()
	m.emit(Event{Kind: EventLeave, At: now, Device: *tracked})
}

func (m *Monitor) forgetIfStale(key string, tracked *device.Device, now time.Time) {
	if m.cfg.ForgetOffline <= 0 || now.Sub(tracked.LastSeen) <= m.cfg.ForgetOffline {
		return
	}
	delete(m.devices, key)
	delete(m.pendingName, key)
	delete(m.nextPing, key)
}

func (m *Monitor) snapshot() []device.Device {
	snapshot := make([]device.Device, 0, len(m.devices))
	for _, tracked := range m.devices {
		snapshot = append(snapshot, *tracked)
	}
	sort.Slice(snapshot, func(i, j int) bool {
		return snapshot[i].IP.Compare(snapshot[j].IP) < 0
	})
	return snapshot
}
