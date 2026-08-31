package ui

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/monitor"
)

func TestWrapTextBreaksOnWordBoundaries(t *testing.T) {
	got := wrapText("joined 192.168.18.1 · Huawei · Router", 20)
	if len(got) < 2 {
		t.Fatalf("expected the text to wrap, got %q", got)
	}
	for i, line := range got {
		if w := lipgloss.Width(line); w > 20 {
			t.Errorf("line %d is %d cells wide, want <= 20: %q", i, w, line)
		}
	}
	// Wrapping must not lose or duplicate content.
	if joined := strings.Join(got, " "); joined != "joined 192.168.18.1 · Huawei · Router" {
		t.Errorf("round trip = %q", joined)
	}
}

// A hostname with no spaces cannot be word-wrapped, but it still must not
// overflow the pane.
func TestWrapTextHardBreaksOverlongWords(t *testing.T) {
	got := wrapText("DESKTOP-1UCSPP4XXXXXXXXXXXXXXXXXXXX", 10)
	if len(got) < 2 {
		t.Fatalf("an overlong word was not broken: %q", got)
	}
	for _, line := range got {
		if w := lipgloss.Width(line); w > 10 {
			t.Errorf("line %q is %d cells wide, want <= 10", line, w)
		}
	}
	if rejoined := strings.Join(got, ""); rejoined != "DESKTOP-1UCSPP4XXXXXXXXXXXXXXXXXXXX" {
		t.Errorf("hard break lost characters: %q", rejoined)
	}
}

func TestWrapTextShortInputStaysOneLine(t *testing.T) {
	got := wrapText("joined 192.168.18.1", 40)
	if len(got) != 1 {
		t.Errorf("short text wrapped unnecessarily: %q", got)
	}
}

func TestWrapTextHandlesDegenerateWidth(t *testing.T) {
	// Must terminate and must not panic.
	if got := wrapText("abc", 0); len(got) != 1 {
		t.Errorf("zero width = %q", got)
	}
	if got := wrapText("", 10); len(got) != 1 || got[0] != "" {
		t.Errorf("empty text = %q", got)
	}
}

func joinEvent(ip, hostname string) monitor.Event {
	return monitor.Event{
		Kind: monitor.EventJoin,
		At:   time.Date(2026, 8, 26, 20, 5, 41, 0, time.UTC),
		Device: device.Device{
			IP:       netip.MustParseAddr(ip),
			MAC:      net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
			Hostname: hostname,
		},
	}
}

// The whole point of the hanging indent: continuation lines must line up
// under the message, not under the clock.
func TestRenderIndentsContinuationLines(t *testing.T) {
	lines := entryFor(joinEvent("192.168.18.8", "DESKTOP-1UCSPP4")).render(30)
	if len(lines) < 2 {
		t.Fatalf("expected a wrapped entry, got %q", lines)
	}
	for _, line := range lines[1:] {
		if !strings.HasPrefix(line, strings.Repeat(" ", logIndent)) {
			t.Errorf("continuation line not indented by %d: %q", logIndent, line)
		}
	}
	// Only the first line carries the timestamp.
	if !strings.Contains(lines[0], "20:05:41") {
		t.Errorf("first line missing the timestamp: %q", lines[0])
	}
	for _, line := range lines[1:] {
		if strings.Contains(line, "20:05:41") {
			t.Errorf("timestamp repeated on a continuation line: %q", line)
		}
	}
}

func TestRenderNeverExceedsPaneWidth(t *testing.T) {
	events := []monitor.Event{
		joinEvent("192.168.18.8", "DESKTOP-1UCSPP4"),
		{Kind: monitor.EventInfo, At: time.Now(), Text: "watching 192.168.18.0/24 on enp6s0 · vendors from /usr/share/nmap/nmap-mac-prefixes"},
		{Kind: monitor.EventError, At: time.Now(), Text: "latency probe failing, LINK/LAT will stay empty: no usable ICMP socket"},
	}
	for _, w := range []int{20, 30, 40, 60} {
		for _, event := range events {
			for _, line := range entryFor(event).render(w) {
				if got := lipgloss.Width(line); got > w {
					t.Errorf("width %d: line is %d cells: %q", w, got, line)
				}
			}
		}
	}
}

// The newest entry must always be the last visible line, however it wrapped.
func TestTailLinesPinsNewestToTheBottom(t *testing.T) {
	events := []monitor.Event{
		joinEvent("192.168.18.1", "router"),
		joinEvent("192.168.18.8", "desktop"),
		joinEvent("192.168.18.5", "newest-device-here"),
	}
	lines := tailLines(events, 40, 4)

	if len(lines) != 4 {
		t.Fatalf("got %d lines, want exactly 4", len(lines))
	}
	if !strings.Contains(strings.Join(lines, " "), "newest-device-here") {
		t.Error("the newest entry is not visible")
	}
}

func TestTailLinesHandlesFewerEventsThanHeight(t *testing.T) {
	lines := tailLines([]monitor.Event{joinEvent("192.168.18.1", "router")}, 40, 10)
	if len(lines) == 0 || len(lines) > 10 {
		t.Errorf("got %d lines, want between 1 and 10", len(lines))
	}
}

func TestHeadLinesStopsAtHeight(t *testing.T) {
	var events []monitor.Event
	for i := 0; i < 20; i++ {
		events = append(events, joinEvent("192.168.18.8", "DESKTOP-1UCSPP4"))
	}
	lines := headLines(events, 30, 5)
	if len(lines) != 5 {
		t.Errorf("got %d lines, want exactly 5", len(lines))
	}
}

func TestEntryForMarksEachKindDistinctly(t *testing.T) {
	markers := map[monitor.EventKind]string{}
	for _, kind := range []monitor.EventKind{monitor.EventJoin, monitor.EventLeave, monitor.EventInfo, monitor.EventError} {
		entry := entryFor(monitor.Event{Kind: kind, At: time.Now(), Text: "x"})
		if entry.marker == "" {
			t.Errorf("kind %v has no marker", kind)
		}
		if previous, clash := markers[kind]; clash {
			t.Errorf("kind %v reused marker %q", kind, previous)
		}
		markers[kind] = entry.marker
	}
	seen := map[string]bool{}
	for kind, marker := range markers {
		if seen[marker] {
			t.Errorf("marker %q is shared by more than one kind (%v)", marker, kind)
		}
		seen[marker] = true
	}
}

// The body must stay plain text: wrapping a string that already contains
// escape sequences would slice through them.
func TestEntryBodyCarriesNoEscapeSequences(t *testing.T) {
	entry := entryFor(joinEvent("192.168.18.8", "desktop"))
	if strings.ContainsRune(entry.body, '\x1b') {
		t.Errorf("body contains escape sequences: %q", entry.body)
	}
}
