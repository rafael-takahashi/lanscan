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
)

func TestPadAndTruncate(t *testing.T) {
	if got := pad("ab", 5); got != "ab   " {
		t.Errorf("pad = %q", got)
	}
	if got := truncate("abcdef", 4); got != "abc…" {
		t.Errorf("truncate = %q, want %q", got, "abc…")
	}
	if got := truncate("abc", 10); got != "abc" {
		t.Errorf("short string was altered: %q", got)
	}
	if got := truncate("abc", 0); got != "" {
		t.Errorf("zero width = %q", got)
	}
}

// Styled strings carry escape sequences; truncating one must never slice
// through an escape or count it as visible width. The escapes are written
// literally because lipgloss emits none when tests run without a TTY, which
// would leave this path untested.
func TestTruncateStyled(t *testing.T) {
	const styled = "\x1b[1mabcdefghij\x1b[0m"
	if w := lipgloss.Width(styled); w != 10 {
		t.Fatalf("fixture width = %d, want 10", w)
	}
	got := truncate(styled, 4)
	if w := lipgloss.Width(got); w > 4 {
		t.Errorf("width = %d, want <= 4", w)
	}
	if !strings.Contains(got, "abcd") {
		t.Errorf("visible text lost: %q", got)
	}
}

func sampleDevices() []device.Device {
	return []device.Device{
		{IP: netip.MustParseAddr("192.168.18.1"), Hostname: "_gateway",
			Vendor: "Huawei Technologies Co.,Ltd", IsGateway: true, LatencyMS: 0.42},
		{IP: netip.MustParseAddr("192.168.18.8"), Hostname: "DESKTOP-1UCSPP4",
			Vendor: "Giga-byte Technology Co.,Ltd.", LatencyMS: 0.31},
	}
}

// Columns must never overflow: any drift shows up as a ragged right edge or a
// wrapped row.
func TestLayoutColumnsNeverOverflows(t *testing.T) {
	for _, w := range []int{30, 40, 60, 64, 70, 80, 120, 200} {
		cols := layoutColumns(w, sampleDevices(), watchlist{})
		if got := totalWidth(cols); got > w+1 {
			t.Errorf("width %d: columns total %d, overflows", w, got)
		}
	}
}

// Latency is a headline reading, so it must survive at realistic pane widths
// rather than being the first thing dropped.
func TestLayoutColumnsKeepsLatencyAtRealisticWidths(t *testing.T) {
	for _, w := range []int{64, 70, 80, 120} {
		cols := layoutColumns(w, sampleDevices(), watchlist{})
		if len(cols) != 8 {
			t.Errorf("width %d: got %d columns, want all 8 including LAT", w, len(cols))
		}
	}
}

// A column must never be stretched far past its content; trailing whitespace
// reads better than a vendor column half the table wide.
func TestLayoutColumnsRespectMaximums(t *testing.T) {
	cols := layoutColumns(400, sampleDevices(), watchlist{})
	for _, c := range cols {
		if c.width > c.max {
			t.Errorf("column %q grew to %d, past its max of %d", c.title, c.width, c.max)
		}
	}
}

// Sizing follows the data: a table of short hostnames must not reserve the
// same NAME width as one holding a long one.
func TestLayoutColumnsSizesNameToContent(t *testing.T) {
	short := []device.Device{{IP: netip.MustParseAddr("192.168.18.1"), Hostname: "nas", LatencyMS: -1}}
	long := []device.Device{{IP: netip.MustParseAddr("192.168.18.1"), Hostname: "a-very-long-hostname-here", LatencyMS: -1}}

	shortName := layoutColumns(64, short, watchlist{})[3]
	longName := layoutColumns(64, long, watchlist{})[3]
	if shortName.width >= longName.width {
		t.Errorf("NAME did not size to content: short=%d long=%d", shortName.width, longName.width)
	}
}

// Squeezing a flexible column is always preferable to losing one outright.
func TestLayoutColumnsShrinksBeforeDropping(t *testing.T) {
	cols := layoutColumns(66, sampleDevices(), watchlist{})
	if len(cols) != 8 {
		t.Fatalf("got %d columns at width 66, want 8", len(cols))
	}
	name := cols[3]
	if name.width < name.min {
		t.Errorf("NAME shrank to %d, below its min of %d", name.width, name.min)
	}
}

func TestLayoutColumnsDropsColumnsWhenNarrow(t *testing.T) {
	cols := layoutColumns(24, sampleDevices(), watchlist{})
	if len(cols) >= 8 {
		t.Errorf("narrow pane kept %d columns; expected some to be dropped", len(cols))
	}
	if len(cols) < 3 {
		t.Errorf("dropped too far: %d columns left", len(cols))
	}
}

func TestLayoutColumnsHandlesEmptyTable(t *testing.T) {
	cols := layoutColumns(64, nil, watchlist{})
	if len(cols) != 8 {
		t.Errorf("got %d columns for an empty table, want 8", len(cols))
	}
	for _, c := range cols {
		if c.width < c.min {
			t.Errorf("column %q is %d wide, below its min of %d", c.title, c.width, c.min)
		}
	}
}

func TestFillPadsToExactHeight(t *testing.T) {
	got := fill([]string{"a"}, 3)
	if n := strings.Count(got, "\n") + 1; n != 3 {
		t.Errorf("got %d lines, want 3", n)
	}
	// Over-long input is cut, not allowed to blow the pane's height.
	got = fill([]string{"a", "b", "c", "d"}, 2)
	if n := strings.Count(got, "\n") + 1; n != 2 {
		t.Errorf("got %d lines, want 2", n)
	}
}

func TestClamp(t *testing.T) {
	if got := clamp(5, 0, 3); got != 3 {
		t.Errorf("clamp high = %d", got)
	}
	if got := clamp(-2, 0, 3); got != 0 {
		t.Errorf("clamp low = %d", got)
	}
}

// scrollStart must not move until the cursor would leave the viewport,
// otherwise the table scrolls on every keypress.
func TestScrollStart(t *testing.T) {
	cases := []struct{ cursor, visible, want int }{
		{0, 10, 0},
		{5, 10, 0},
		{9, 10, 0},
		{10, 10, 1},
		{15, 10, 6},
	}
	for _, c := range cases {
		if got := scrollStart(c.cursor, c.visible); got != c.want {
			t.Errorf("scrollStart(%d, %d) = %d, want %d", c.cursor, c.visible, got, c.want)
		}
	}
}

func TestIsQuitKey(t *testing.T) {
	for _, key := range []string{"q", "ctrl+c", "esc"} {
		if !isQuitKey(key) {
			t.Errorf("%q should quit", key)
		}
	}
	for _, key := range []string{"Q", "tab", "j", "k", ""} {
		if isQuitKey(key) {
			t.Errorf("%q should not quit", key)
		}
	}
}

func TestMacDetail(t *testing.T) {
	real := device.Device{MAC: net.HardwareAddr{0x00, 0x0c, 0x29, 0x11, 0x22, 0x33}}
	if got := macDetail(real); got != "00:0c:29:11:22:33" {
		t.Errorf("macDetail = %q", got)
	}
	// A randomized MAC must say so, or the empty vendor column looks broken.
	randomized := device.Device{MAC: net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}}
	if got := macDetail(randomized); !strings.Contains(got, "randomized") {
		t.Errorf("macDetail = %q, want a randomized marker", got)
	}
	if got := macDetail(device.Device{}); got != "—" {
		t.Errorf("macDetail with no MAC = %q", got)
	}
}

func TestJoinPorts(t *testing.T) {
	got := joinPorts([]device.Port{{Number: 139, Name: "netbios-ssn"}, {Number: 445}})
	if !strings.Contains(got, "139/netbios-ssn") {
		t.Errorf("joinPorts = %q, want the service name", got)
	}
	if !strings.Contains(got, "445") {
		t.Errorf("joinPorts = %q, want the unnamed port", got)
	}
	if got := joinPorts(nil); got != "" {
		t.Errorf("joinPorts(nil) = %q", got)
	}
}

// The status column is the fastest read in the table, so online and offline
// must never render the same glyph.
func TestDeviceCellsDistinguishStatus(t *testing.T) {
	online := deviceCells(device.Device{IP: netip.MustParseAddr("192.168.18.5"), Status: device.Online, LatencyMS: -1}, watchlist{})
	offline := deviceCells(device.Device{IP: netip.MustParseAddr("192.168.18.5"), Status: device.Offline, LatencyMS: -1}, watchlist{})
	if online[0] == offline[0] {
		t.Errorf("online and offline render identically as %q", online[0])
	}
	if online[7] != "—" {
		t.Errorf("unmeasured latency = %q, want an em dash", online[7])
	}
}

func TestLatencyFormatting(t *testing.T) {
	cases := map[float64]string{0.42: "0.42ms", 15.23: "15.2ms", -1: "—"}
	for value, want := range cases {
		got := latency(device.Device{LatencyMS: value})
		if got != want {
			t.Errorf("latency(%v) = %q, want %q", value, got, want)
		}
	}
}

// logModel is a dashboard holding n events, sized so the log pane shows fewer
// lines than there are entries and scrolling is therefore meaningful.
func logModel(n int) Model {
	events := make([]monitor.Event, n)
	for i := range events {
		events[i] = monitor.Event{
			Kind: monitor.EventInfo,
			At:   time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC),
			Text: fmt.Sprintf("event %04d", i),
		}
	}
	return Model{log: events, logStick: true, focus: focusLog, width: 80, height: 30}
}

func (m Model) renderedLog() string { return m.logPane(40, m.logHeight()) }

// Regression: holding a scroll key used to push logOff past the last useful
// position, where nothing changed on screen. Every one of those presses then
// had to be undone before the view moved at all, so a long press down cost an
// equally long press up to escape.
func TestLogScrollDownStopsAtTheBottom(t *testing.T) {
	m := logModel(40)
	for i := 0; i < 300; i++ {
		m.move(1)
	}

	if m.logOff != m.maxLogOffset() {
		t.Errorf("logOff = %d after 300 presses, want the bottom %d", m.logOff, m.maxLogOffset())
	}

	// One press back must move the view immediately, not after a backlog.
	atBottom := m.renderedLog()
	m.move(-1)
	if m.renderedLog() == atBottom {
		t.Error("a single press up after scrolling down did not move the view")
	}
}

// The same accumulation was reachable from the top of the log.
func TestLogScrollUpStopsAtTheTop(t *testing.T) {
	m := logModel(40)
	for i := 0; i < 300; i++ {
		m.move(-1)
	}

	if m.logOff != 0 {
		t.Errorf("logOff = %d after 300 presses up, want 0", m.logOff)
	}
	atTop := m.renderedLog()
	m.move(1)
	if m.renderedLog() == atTop {
		t.Error("a single press down after scrolling up did not move the view")
	}
}

// While pinned, the pane follows the newest entry and logOff says nothing
// about what is on screen. Scrolling must resume from what the user can see,
// not from a stale offset - otherwise the first keypress jumps to the top.
func TestLogScrollResumesFromThePinnedView(t *testing.T) {
	m := logModel(2000)
	if m.logOff != 0 || !m.logStick {
		t.Fatalf("fixture is not pinned with a stale offset: logOff=%d stick=%v", m.logOff, m.logStick)
	}
	pinned := m.renderedLog()

	m.move(-1)

	if m.logOff != m.maxLogOffset()-1 {
		t.Errorf("logOff = %d, want one line above the bottom %d", m.logOff, m.maxLogOffset()-1)
	}
	if !strings.Contains(m.renderedLog(), "event 1998") {
		t.Error("scrolling up from the pinned view did not land next to the newest entry")
	}
	if strings.Contains(m.renderedLog(), "event 0000") {
		t.Error("scrolling up from the pinned view jumped to the top of the log")
	}
	if m.logStick {
		t.Error("scrolling away from the newest entry left the log pinned")
	}
	if m.renderedLog() == pinned {
		t.Error("the view did not move")
	}
}

// Pressing down while already at the newest entry must be inert, and must
// keep the log pinned so later events still arrive on screen.
func TestLogStaysPinnedWhenScrollingPastTheNewestEntry(t *testing.T) {
	m := logModel(40)
	m.moveToEnd()
	pinned := m.renderedLog()

	for i := 0; i < 50; i++ {
		m.move(1)
	}

	if !m.logStick {
		t.Error("scrolling down at the bottom unpinned the log")
	}
	if got := m.renderedLog(); got != pinned {
		t.Error("the view moved below the newest entry")
	}
}

// A log shorter than the pane has nowhere to scroll, so the offset must not
// drift away from zero.
func TestLogWithNothingToScrollKeepsOffsetAtZero(t *testing.T) {
	m := logModel(3)
	for i := 0; i < 20; i++ {
		m.move(1)
	}

	if m.logOff != 0 {
		t.Errorf("logOff = %d, want 0 when every entry already fits", m.logOff)
	}
	if !m.logStick {
		t.Error("a log that cannot scroll became unpinned")
	}
}

// Paging is the same code path, so it must respect the same bottom.
func TestLogPagingRespectsTheBottom(t *testing.T) {
	m := logModel(40)
	for i := 0; i < 20; i++ {
		m.move(m.pageStep())
	}

	if m.logOff != m.maxLogOffset() {
		t.Errorf("logOff = %d after paging down, want the bottom %d", m.logOff, m.maxLogOffset())
	}
}

// wrappedLogModel holds entries long enough to wrap onto several lines each,
// so the pane overflows on far fewer entries than it has lines.
func wrappedLogModel(n int) Model {
	events := make([]monitor.Event, n)
	for i := range events {
		events[i] = monitor.Event{
			Kind: monitor.EventError,
			At:   time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC),
			Text: fmt.Sprintf("latency probe failing, LINK/LAT will stay empty: "+
				"write ip4 0.0.0.0 to 192.168.18.%d port 0: invalid argument", i),
		}
	}
	return Model{log: events, logStick: true, focus: focusLog, width: 80, height: 30}
}

// Regression: the scroll bottom was counted in entries while the pane is
// measured in lines. A dozen wrapped errors fill far more than a screen, but
// twelve is fewer than the pane's line count, so the log was declared to have
// nowhere to scroll and the up key did nothing at all.
func TestLogScrollsWhenWrappedEntriesOverflowThePane(t *testing.T) {
	m := wrappedLogModel(12)
	width, height := m.logWidth(), m.logHeight()

	rendered := 0
	for _, event := range m.log {
		rendered += len(entryFor(event).render(width))
	}
	if rendered <= height {
		t.Fatalf("fixture renders %d lines into a %d-line pane; it must overflow", rendered, height)
	}
	if m.maxLogOffset() == 0 {
		t.Fatalf("log of %d entries rendering %d lines was declared unscrollable", len(m.log), rendered)
	}

	pinned := m.logPane(width, height)
	m.move(-1)
	if m.logPane(width, height) == pinned {
		t.Error("pressing up did not move the view")
	}
}

// The bottom is the first entry of the last screenful: the entries from there
// to the newest must fill the pane, and one entry later must not.
func TestMaxLogOffsetIsTheLastScreenful(t *testing.T) {
	m := wrappedLogModel(12)
	width, height := m.logWidth(), m.logHeight()

	linesFrom := func(offset int) int {
		lines := 0
		for _, event := range m.log[offset:] {
			lines += len(entryFor(event).render(width))
		}
		return lines
	}

	bottom := m.maxLogOffset()
	if got := linesFrom(bottom); got < height {
		t.Errorf("the last screenful renders %d lines, want at least the pane's %d", got, height)
	}
	if bottom+1 < len(m.log) {
		if got := linesFrom(bottom + 1); got >= height {
			t.Errorf("offset %d still fills the pane (%d lines), so it is not the bottom", bottom+1, got)
		}
	}
}

// Short entries that never wrap must keep the cheap one-line-per-entry
// arithmetic, so the fix for wrapping cannot cost the common case its bottom.
func TestMaxLogOffsetWithUnwrappedEntries(t *testing.T) {
	m := logModel(40)
	if want := len(m.log) - m.logHeight(); m.maxLogOffset() != want {
		t.Errorf("maxLogOffset = %d, want %d for entries that each fit one line", m.maxLogOffset(), want)
	}
}

// A page must be worth the keystroke on a tall terminal and must not overshoot
// a short one, so it is measured against the pane rather than fixed.
func TestPageStepFollowsThePaneHeight(t *testing.T) {
	tall, short := logModel(400), logModel(400)
	tall.height, short.height = 60, 14

	if tall.pageStep() <= short.pageStep() {
		t.Errorf("page on a 60-line terminal = %d, not larger than %d on a 14-line one",
			tall.pageStep(), short.pageStep())
	}
	if short.pageStep() >= short.logHeight() {
		t.Errorf("page of %d entries does not fit the %d-line pane",
			short.pageStep(), short.logHeight())
	}
}

// Wrapped entries occupy several lines each, so far fewer of them fit a page
// than the pane has lines. Counting entries as lines would page past unread
// events.
func TestPageStepCountsWrappedEntriesOnce(t *testing.T) {
	m := wrappedLogModel(200)
	m.logStick = false
	m.focus = focusLog

	if got := m.pageStep(); got >= m.logHeight() {
		t.Errorf("page = %d entries, but only %d lines are visible and each entry wraps",
			got, m.logHeight())
	}
}

// The half page exists to move quickly while leaving context on screen; a half
// that equals the whole page would defeat that.
func TestHalfPageIsShorterThanAPage(t *testing.T) {
	m := logModel(400)
	if m.halfPageStep() >= m.pageStep() {
		t.Errorf("half page = %d, page = %d", m.halfPageStep(), m.pageStep())
	}
	if m.halfPageStep() < 1 {
		t.Error("half page does not move at all")
	}
}

// A pane too small to page still has to move, or the binding is dead.
func TestPageStepAlwaysMoves(t *testing.T) {
	m := logModel(3)
	m.height = minHeight
	for _, pane := range []focus{focusDevices, focusLog} {
		m.focus = pane
		if m.pageStep() < 1 || m.halfPageStep() < 1 {
			t.Errorf("focus %d: page = %d, half = %d", pane, m.pageStep(), m.halfPageStep())
		}
	}
}

// Paging the device pane must land inside the list, not past its end.
func TestDevicePagingStaysInTheList(t *testing.T) {
	m := Model{focus: focusDevices, width: 80, height: 30}
	for i := 0; i < 30; i++ {
		m.devices = append(m.devices, device.Device{IP: netip.AddrFrom4([4]byte{192, 168, 1, byte(i)})})
	}
	m = press(m, "ctrl+down")
	if m.cursor < 1 || m.cursor >= len(m.devices) {
		t.Errorf("cursor = %d after one page down over %d devices", m.cursor, len(m.devices))
	}
	m = press(m, "ctrl+u")
	if m.cursor < 0 {
		t.Errorf("cursor = %d after half a page up", m.cursor)
	}
}
