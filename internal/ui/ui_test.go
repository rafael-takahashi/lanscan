package ui

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"lanscan/internal/device"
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

// Columns must fill the pane exactly: any drift shows up as a ragged right
// edge or a wrapped row.
func TestLayoutColumnsFitsWidth(t *testing.T) {
	for _, w := range []int{40, 60, 80, 120, 200} {
		cols := layoutColumns(w)
		total := 1 // selection marker
		for _, c := range cols {
			total += c.width + 1
		}
		if total > w+1 {
			t.Errorf("width %d: columns total %d, overflows", w, total)
		}
		if w >= 60 && len(cols) != 7 {
			t.Errorf("width %d: got %d columns, want all 7", w, len(cols))
		}
	}
}

func TestLayoutColumnsDropsColumnsWhenNarrow(t *testing.T) {
	cols := layoutColumns(24)
	if len(cols) >= 7 {
		t.Errorf("narrow pane kept %d columns; expected some to be dropped", len(cols))
	}
	if len(cols) < 3 {
		t.Errorf("dropped too far: %d columns left", len(cols))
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
	online := deviceCells(device.Device{IP: netip.MustParseAddr("192.168.18.5"), Status: device.Online, LatencyMS: -1})
	offline := deviceCells(device.Device{IP: netip.MustParseAddr("192.168.18.5"), Status: device.Offline, LatencyMS: -1})
	if online[0] == offline[0] {
		t.Errorf("online and offline render identically as %q", online[0])
	}
	if online[6] != "—" {
		t.Errorf("unmeasured latency = %q, want an em dash", online[6])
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
