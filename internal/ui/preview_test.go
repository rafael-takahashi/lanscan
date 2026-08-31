package ui

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/monitor"
	"github.com/rafael-takahashi/lanscan/internal/netif"
)

func mac(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }

var previewTime = time.Date(2026, 8, 26, 20, 5, 41, 0, time.UTC)

func previewDevices() []device.Device {
	at := previewTime
	return []device.Device{
		{IP: netip.MustParseAddr("192.168.18.1"), MAC: mac("e0:c3:f3:11:22:33"),
			Vendor: "Huawei Technologies Co.,Ltd", Hostname: "_gateway", Status: device.Online,
			IsGateway: true, LatencyMS: 0.42, TTL: 64, FirstSeen: at, LastSeen: at},
		{IP: netip.MustParseAddr("192.168.18.3"), MAC: mac("6a:1b:2c:3d:4e:5f"),
			Status: device.Offline, LatencyMS: -1, FirstSeen: at, LastSeen: at},
		{IP: netip.MustParseAddr("192.168.18.8"), MAC: mac("1c:1b:0d:aa:bb:cc"),
			Vendor: "Giga-byte Technology Co.,Ltd.", Hostname: "DESKTOP-1UCSPP4", Status: device.Online,
			LatencyMS: 0.31, TTL: 128, DeepScanned: true, FirstSeen: at, LastSeen: at,
			OpenPorts: []device.Port{{Number: 135, Name: "msrpc"}, {Number: 445, Name: "microsoft-ds"}}},
		{IP: netip.MustParseAddr("192.168.18.11"), MAC: mac("30:56:0f:1d:1c:4e"),
			Vendor: "ASRock Incorporation", Hostname: "docker", Status: device.Online,
			IsSelf: true, LatencyMS: -1, FirstSeen: at, LastSeen: at},
		{IP: netip.MustParseAddr("192.168.18.12"), MAC: mac("3c:7c:3f:99:88:77"),
			Vendor: "Intel Corporate", Status: device.Online, LatencyMS: 15.2, TTL: 64,
			FirstSeen: at, LastSeen: at},
	}
}

func previewEvents() []monitor.Event {
	devices := previewDevices()
	at := previewTime
	return []monitor.Event{
		{Kind: monitor.EventInfo, At: at, Text: "watching 192.168.18.0/24 on enp6s0"},
		{Kind: monitor.EventJoin, At: at, Device: devices[0]},
		{Kind: monitor.EventJoin, At: at, Device: devices[2]},
		{Kind: monitor.EventJoin, At: at.Add(time.Second), Device: devices[4]},
		{Kind: monitor.EventInfo, At: at.Add(6 * time.Second), Text: "192.168.18.8 identified as Windows PC"},
		{Kind: monitor.EventLeave, At: at.Add(20 * time.Second), Device: devices[1]},
	}
}

func previewModel() Model {
	return Model{
		ifi: &netif.Iface{
			Interface: &net.Interface{Name: "enp6s0"},
			Prefix:    netip.MustParsePrefix("192.168.18.0/24"),
		},
		devices:  previewDevices(),
		log:      previewEvents(),
		ready:    true,
		logStick: true,
		width:    110,
		height:   22,
		cursor:   2,
	}
}

// TestPreviewLayout doubles as a visual harness: run with -v to eyeball the
// dashboard without starting a real capture.
func TestPreviewLayout(t *testing.T) {
	view := previewModel().View()
	fmt.Printf("\n%s\n", view)
	assertNoLineExceeds(t, view, 110)
}

// A filtered dashboard is worth eyeballing too: the titles change, the panes
// narrow their contents, and the geometry must survive both.
func TestPreviewFiltered(t *testing.T) {
	m := press(previewModel(), "/", "w", "i", "n", "enter")
	m = press(m, "tab", "/", "j", "o", "i", "n", "e", "d")
	view := m.View()
	fmt.Printf("\n%s\n", view)
	assertNoLineExceeds(t, view, 110)
}

// A query longer than the pane is wide must be clipped by the title, not
// widen the box past the terminal edge.
func TestLongFilterQueryDoesNotWidenThePane(t *testing.T) {
	m := previewModel()
	m.deviceFilter = filter{query: strings.Repeat("long", 40), editing: true}
	assertNoLineExceeds(t, m.View(), m.width)
}

// Rendering across a range of sizes is the real regression guard: the body
// must never scroll horizontally, whatever the terminal is.
func TestViewNeverExceedsTerminalWidth(t *testing.T) {
	m := previewModel()
	for _, size := range []struct{ w, h int }{
		{60, 12}, {70, 16}, {80, 20}, {110, 22}, {140, 40}, {200, 50},
	} {
		m.width, m.height = size.w, size.h
		assertNoLineExceeds(t, m.View(), size.w)
	}
}

func assertNoLineExceeds(t *testing.T, view string, width int) {
	t.Helper()
	for i, line := range strings.Split(view, "\n") {
		if got := lipgloss.Width(line); got > width {
			t.Errorf("width %d: line %d is %d cells wide: %q", width, i, got, line)
		}
	}
}

// A terminal too small to render must say so rather than produce a mangled
// layout.
func TestViewRefusesTinyTerminals(t *testing.T) {
	m := previewModel()
	m.width, m.height = 30, 8
	if view := m.View(); !strings.Contains(view, "too small") {
		t.Errorf("tiny terminal rendered %q, want a size warning", view)
	}
}

// The detail pane exists to carry what the table abbreviates, so the full
// registry vendor name must appear there even though the column truncates it.
func TestDetailPaneShowsUnabbreviatedVendor(t *testing.T) {
	m := previewModel()
	detail := m.detail(m.visibleDevices(), 60, detailHeight)
	if !strings.Contains(detail, "Giga-byte Technology Co.,Ltd.") {
		t.Errorf("detail pane missing the full vendor name:\n%s", detail)
	}
}

// The watch markers and the header count are the whole of the feature's
// visible surface, so they earn a harness of their own.
func TestPreviewWatched(t *testing.T) {
	m := previewModel()
	m.watched.toggle(m.devices[1])
	m.watched.toggle(m.devices[3])
	view := m.View()
	fmt.Printf("\n%s\n", view)
	assertNoLineExceeds(t, view, 110)
}
