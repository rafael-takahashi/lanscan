package ui

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/monitor"
)

func filterDeviceFixtures() []device.Device {
	return []device.Device{
		{IP: netip.MustParseAddr("192.168.18.1"), Hostname: "_gateway",
			Vendor: "Huawei Technologies Co.,Ltd", IsGateway: true, Status: device.Online},
		{IP: netip.MustParseAddr("192.168.18.8"), Hostname: "DESKTOP-1UCSPP4",
			Vendor: "Giga-byte Technology Co.,Ltd.", Status: device.Online},
		{IP: netip.MustParseAddr("192.168.18.42"),
			MAC: net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}, Status: device.Offline},
	}
}

func hostnames(devices []device.Device) []string {
	names := make([]string, 0, len(devices))
	for _, d := range devices {
		names = append(names, firstNonEmpty(d.Hostname, d.IP.String()))
	}
	return names
}

func TestFilterDevicesMatchesEveryVisibleField(t *testing.T) {
	devices := filterDeviceFixtures()
	cases := map[string][]string{
		"desktop":    {"DESKTOP-1UCSPP4"}, // hostname, case-insensitively
		"huawei":     {"_gateway"},        // full vendor name
		"18.4":       {"192.168.18.42"},   // partial IP
		"02:11":      {"192.168.18.42"},   // MAC
		"randomized": {"192.168.18.42"},   // derived label, not a raw field
		"offline":    {"192.168.18.42"},   // status
		"192.168":    {"_gateway", "DESKTOP-1UCSPP4", "192.168.18.42"},
	}
	for query, want := range cases {
		got := hostnames(filterDevices(devices, query, watchlist{}))
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("filterDevices(%q) = %v, want %v", query, got, want)
		}
	}
}

// Terms are ANDed: a second word must narrow the result, not widen it.
func TestFilterDevicesRequiresEveryTerm(t *testing.T) {
	devices := filterDeviceFixtures()
	if got := filterDevices(devices, "192.168 gateway", watchlist{}); len(got) != 1 {
		t.Errorf("two terms matched %d devices, want 1", len(got))
	}
	if got := filterDevices(devices, "gateway desktop", watchlist{}); len(got) != 0 {
		t.Errorf("contradictory terms matched %d devices, want 0", len(got))
	}
}

// An empty query is not a filter, and must not cost a copy on every frame.
func TestFilterDevicesEmptyQueryReturnsTheInput(t *testing.T) {
	devices := filterDeviceFixtures()
	got := filterDevices(devices, "   ", watchlist{})
	if len(got) != len(devices) {
		t.Fatalf("blank query kept %d of %d devices", len(got), len(devices))
	}
	if got := filterDevices(devices, "", watchlist{}); &got[0] != &devices[0] {
		t.Error("empty query copied the slice")
	}
}

func TestFilterEventsMatchesTextAndDevice(t *testing.T) {
	events := []monitor.Event{
		{Kind: monitor.EventJoin, At: time.Date(2026, 1, 1, 10, 30, 0, 0, time.UTC),
			Device: device.Device{IP: netip.MustParseAddr("192.168.18.8"), Hostname: "DESKTOP-1UCSPP4",
				Vendor: "Giga-byte Technology Co.,Ltd."}},
		{Kind: monitor.EventError, At: time.Date(2026, 1, 1, 10, 31, 0, 0, time.UTC),
			Text: "arp socket closed"},
	}
	cases := map[string]int{
		"joined":   1,
		"desktop":  1,
		"giga":     1, // vendor never printed on the line itself
		"socket":   1,
		"10:3":     2, // timestamps are searchable
		"loopback": 0,
	}
	for query, want := range cases {
		if got := len(filterEvents(events, query, watchlist{})); got != want {
			t.Errorf("filterEvents(%q) matched %d, want %d", query, got, want)
		}
	}
}

func TestFilterEditBuildsAndAbandonsQueries(t *testing.T) {
	f := filter{editing: true}
	for _, key := range []string{"a", "p", " ", "x", "backspace"} {
		f = f.edit(key)
	}
	if f.query != "ap " {
		t.Errorf("query = %q, want %q", f.query, "ap ")
	}
	// Named keys are navigation, not text.
	if f.edit("ctrl+down").query != "ap " {
		t.Errorf("a named key leaked into the query: %q", f.edit("ctrl+down").query)
	}
	if got := f.edit("enter"); got.editing || got.query != "ap " {
		t.Errorf("enter = %+v, want the query kept and the prompt closed", got)
	}
	if got := f.edit("esc"); got.active() || got.editing {
		t.Errorf("esc = %+v, want an empty filter", got)
	}
	if got := f.edit("ctrl+u"); got.query != "" || !got.editing {
		t.Errorf("ctrl+u = %+v, want the query cleared and the prompt open", got)
	}
}

func TestFilterLabelReportsMatchCounts(t *testing.T) {
	if got := (filter{}).label(3, 3); got != "" {
		t.Errorf("an idle filter rendered %q", got)
	}
	if got := (filter{editing: true}).label(3, 3); !strings.Contains(got, filterCursor) {
		t.Errorf("an open empty prompt = %q, want a cursor", got)
	}
	if got := (filter{query: "apple"}).label(1, 12); !strings.Contains(got, "1/12") {
		t.Errorf("label = %q, want the match counts", got)
	}
}

func filterModel() Model {
	return Model{devices: filterDeviceFixtures(), width: 100, height: 30, ready: true,
		logStick: true, log: []monitor.Event{{Kind: monitor.EventInfo, Text: "sweep done"}}}
}

// press feeds keys to the model the way bubbletea does: named keys arrive as
// their own type, printable ones as runes.
func press(m Model, keys ...string) Model {
	for _, key := range keys {
		next, _ := m.handleKey(keyMsg(key))
		m = next.(Model)
	}
	return m
}

func keyMsg(key string) tea.KeyMsg {
	named := map[string]tea.KeyType{
		"enter": tea.KeyEnter, "esc": tea.KeyEsc, "backspace": tea.KeyBackspace,
		"tab": tea.KeyTab, "space": tea.KeySpace,
	}
	if keyType, ok := named[key]; ok {
		return tea.KeyMsg{Type: keyType}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
}

// The prompt has to swallow the bindings that would otherwise act: "q" quits
// the dashboard everywhere else, and typing it must not end the session.
func TestFilterPromptSwallowsQuitAndNavigation(t *testing.T) {
	m := press(filterModel(), "/", "q")
	if m.quitting {
		t.Fatal("typing q into the prompt quit the dashboard")
	}
	if m.deviceFilter.query != "q" {
		t.Errorf("query = %q, want %q", m.deviceFilter.query, "q")
	}
	m = press(m, "esc")
	if m.deviceFilter.active() || m.quitting {
		t.Errorf("esc = %+v, want the filter cleared and the dashboard alive", m.deviceFilter)
	}
}

// Esc is the way back to an unfiltered pane, so it may only quit once there is
// no filter left to clear.
func TestEscClearsFilterBeforeQuitting(t *testing.T) {
	m := press(filterModel(), "/", "h", "enter")
	if m.deviceFilter.editing {
		t.Fatal("enter left the prompt open")
	}
	m = press(m, "esc")
	if m.quitting {
		t.Fatal("esc quit while a filter was still applied")
	}
	if m = press(m, "esc"); !m.quitting {
		t.Error("esc with no filter left did not quit")
	}
}

// The cursor indexes the matches, so a query that shrinks the list under it
// must pull it back in bounds rather than leave it pointing past the end.
func TestFilteringClampsTheCursor(t *testing.T) {
	m := filterModel()
	m.cursor = 2
	m = press(m, "/", "h", "u", "a")
	if len(m.visibleDevices()) != 1 {
		t.Fatalf("query matched %d devices, want 1", len(m.visibleDevices()))
	}
	if m.cursor != 0 {
		t.Errorf("cursor = %d, want 0", m.cursor)
	}
	// The detail box reads the same slice, so an unclamped cursor crashes here.
	if got := m.detail(m.visibleDevices(), 60, detailHeight); !strings.Contains(got, "Huawei") {
		t.Errorf("detail box shows the wrong device:\n%s", got)
	}
}

// Tab is the one binding the prompt passes through, so a query started in
// the wrong pane can be abandoned by simply moving on.
func TestTabLeavesThePromptAndSwitchesPane(t *testing.T) {
	m := press(filterModel(), "/", "h", "u", "a", "tab")
	if m.focus != focusLog {
		t.Error("tab did not switch panes from an open prompt")
	}
	if m.deviceFilter.editing {
		t.Error("the device prompt stayed open after tab")
	}
	if m.deviceFilter.query != "hua" {
		t.Errorf("tab lost the typed query: %q", m.deviceFilter.query)
	}
	if m = press(m, "j", "o", "i"); m.logFilter.active() {
		t.Errorf("keys after tab still went to a prompt: %q", m.logFilter.query)
	}
}

// Each pane keeps its own query: filtering events must not hide devices.
func TestFiltersArePerPane(t *testing.T) {
	m := press(filterModel(), "tab", "/", "s", "w", "e", "e", "p")
	if m.logFilter.query != "sweep" {
		t.Errorf("log query = %q", m.logFilter.query)
	}
	if m.deviceFilter.active() {
		t.Error("the device pane picked up the event query")
	}
	if len(m.visibleDevices()) != len(m.devices) {
		t.Error("filtering events narrowed the device table")
	}
}

// A narrowed pane that looks like a full one is the one way this can mislead.
func TestPaneTitlesShowTheFilter(t *testing.T) {
	m := press(filterModel(), "/", "h", "u", "a")
	if got := m.deviceTitle(); !strings.Contains(got, "hua") || !strings.Contains(got, "1/3") {
		t.Errorf("device title = %q, want the query and its counts", got)
	}
	if got := m.logTitle(); got != "Events" {
		t.Errorf("log title = %q, want it untouched", got)
	}
}

func TestEmptyPanesExplainTheFilter(t *testing.T) {
	m := press(filterModel(), "/", "z", "z", "z")
	if got := m.emptyDeviceNote(); !strings.Contains(got, "filter") {
		t.Errorf("device note = %q, want it to blame the filter", got)
	}
	m = press(m, "esc")
	if got := m.emptyDeviceNote(); strings.Contains(got, "filter") {
		t.Errorf("device note = %q, want the first-sweep note back", got)
	}
	rows := m.deviceRows(nil, 60, 6)
	if len(rows) != 2 {
		t.Errorf("an empty table rendered %d lines, want a header and a note: %v", len(rows), rows)
	}
}

// The log offset is measured in matches, so shrinking the match set under a
// scrolled log must not strand it past the newest visible entry.
func TestLogFilterClampsTheScrollOffset(t *testing.T) {
	m := logModel(40)
	m.moveToStart()
	if m.logOff != 0 || m.logStick {
		t.Fatalf("setup: logOff = %d, stick = %v", m.logOff, m.logStick)
	}
	m.logOff = 30
	m = press(m, "/", "e", "v", "e", "n", "t", "space", "0", "0", "0", "1")
	if len(m.visibleLog()) != 1 {
		t.Fatalf("query matched %d events, want 1", len(m.visibleLog()))
	}
	if m.logOff > m.maxLogOffset() {
		t.Errorf("logOff = %d, past the bottom %d", m.logOff, m.maxLogOffset())
	}
	if got := m.logPane(40, m.logHeight()); !strings.Contains(got, "event 0001") {
		t.Errorf("the single match is not on screen:\n%s", got)
	}
}

// Filtering must never widen a pane or spill past its width.
func TestFilteredPaneKeepsItsGeometry(t *testing.T) {
	m := press(filterModel(), "/", "h", "u", "a")
	for _, line := range strings.Split(m.devicePane(60, 20), "\n") {
		if w := len([]rune(line)); w > 60 {
			t.Errorf("line overflows the pane at %d cells: %q", w, line)
		}
	}
	if lines := strings.Count(m.devicePane(60, 20), "\n") + 1; lines != 20 {
		t.Errorf("filtered pane is %d lines tall, want 20", lines)
	}
}

func TestFilterCountsStayHonestAsDevicesArrive(t *testing.T) {
	m := press(filterModel(), "/", "h", "u", "a", "enter")
	m.setDevices(append(filterDeviceFixtures(), device.Device{
		IP: netip.MustParseAddr("192.168.18.99"), Vendor: "Huawei Technologies Co.,Ltd"}))
	if got := len(m.visibleDevices()); got != 2 {
		t.Errorf("%d matches after a new device arrived, want 2", got)
	}
	if got := m.deviceTitle(); !strings.Contains(got, fmt.Sprintf("%d/%d", 2, 4)) {
		t.Errorf("title = %q, want 2/4", got)
	}
}
