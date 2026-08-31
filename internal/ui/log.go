package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/rafael-takahashi/lanscan/internal/monitor"
)

// logIndent is the width of the "HH:MM:SS x " prefix. Continuation lines are
// indented by it so they align under the message rather than under the clock,
// which keeps the timestamp column scannable.
const logIndent = len("15:04:05") + len(" x ")

// logEntry is one event decomposed into a fixed prefix and plain body text.
// The body carries no styling of its own, because wrapping a string that
// already contains escape sequences would slice through them.
type logEntry struct {
	stamp       string
	marker      string
	markerStyle lipgloss.Style
	body        string
	bodyStyle   lipgloss.Style
	styleBody   bool
}

func entryFor(event monitor.Event) logEntry {
	stamp := event.At.Format("15:04:05")
	switch event.Kind {
	case monitor.EventJoin:
		return logEntry{stamp: stamp, marker: "▲", markerStyle: styOnline, body: "joined " + eventTarget(event)}
	case monitor.EventLeave:
		return logEntry{stamp: stamp, marker: "▼", markerStyle: styOffline, body: "left " + eventTarget(event)}
	case monitor.EventError:
		return logEntry{stamp: stamp, marker: "!", markerStyle: styOffline,
			body: event.Text, bodyStyle: styOffline, styleBody: true}
	default:
		return logEntry{stamp: stamp, marker: "·", markerStyle: styMuted,
			body: event.Text, bodyStyle: styMuted, styleBody: true}
	}
}

func eventTarget(event monitor.Event) string {
	target := event.Device.IP.String()
	if label := event.Device.Label(); label != "" && label != target {
		target += " · " + label
	}
	return target
}

// render lays the entry out across as many lines as its body needs.
func (l logEntry) render(w int) []string {
	chunks := wrapText(l.body, max(1, w-logIndent))
	prefix := styMuted.Render(l.stamp) + " " + l.markerStyle.Render(l.marker) + " "
	lines := []string{prefix + l.renderBody(chunks[0])}
	indent := strings.Repeat(" ", logIndent)
	for _, chunk := range chunks[1:] {
		lines = append(lines, indent+l.renderBody(chunk))
	}
	return lines
}

func (l logEntry) renderBody(text string) string {
	if l.styleBody {
		return l.bodyStyle.Render(text)
	}
	return text
}

// wrapText breaks text on word boundaries, falling back to a hard break for a
// single word too long to fit - an unbroken hostname must not overflow the
// pane.
func wrapText(text string, width int) []string {
	if width < 1 {
		return []string{text}
	}
	var lines []string
	current := ""
	for _, word := range strings.Fields(text) {
		current = appendWord(&lines, current, word, width)
		current = breakOverlong(&lines, current, width)
	}
	if current != "" {
		lines = append(lines, current)
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func appendWord(lines *[]string, current, word string, width int) string {
	switch {
	case current == "":
		return word
	case lipgloss.Width(current)+1+lipgloss.Width(word) <= width:
		return current + " " + word
	default:
		*lines = append(*lines, current)
		return word
	}
}

func breakOverlong(lines *[]string, current string, width int) string {
	for lipgloss.Width(current) > width {
		head, tail := splitAtWidth(current, width)
		*lines = append(*lines, head)
		current = tail
	}
	return current
}

// splitAtWidth cuts at the last rune boundary that still fits, so wide runes
// never straddle the edge.
func splitAtWidth(text string, width int) (head, tail string) {
	runes := []rune(text)
	fits := 0
	for fits < len(runes) && lipgloss.Width(string(runes[:fits+1])) <= width {
		fits++
	}
	if fits == 0 {
		fits = 1
	}
	return string(runes[:fits]), string(runes[fits:])
}

func (m Model) logPane(w, h int) string {
	events := m.visibleLog()
	if len(events) == 0 {
		return fill([]string{styMuted.Render(m.emptyLogNote())}, h)
	}
	if m.logStick {
		return fill(tailLines(events, w, h), h)
	}
	offset := clamp(m.logOff, 0, len(events)-1)
	return fill(headLines(events[offset:], w, h), h)
}

func (m Model) emptyLogNote() string {
	if m.logFilter.active() {
		return "no events match this filter"
	}
	return "no events yet"
}

// tailLines renders backwards from the newest entry, so the last visible line
// is always the most recent one regardless of how entries wrapped.
func tailLines(events []monitor.Event, w, h int) []string {
	var lines []string
	for i := len(events) - 1; i >= 0 && len(lines) < h; i-- {
		lines = append(entryFor(events[i]).render(w), lines...)
	}
	if len(lines) > h {
		lines = lines[len(lines)-h:]
	}
	return lines
}

func headLines(events []monitor.Event, w, h int) []string {
	var lines []string
	for _, event := range events {
		lines = append(lines, entryFor(event).render(w)...)
		if len(lines) >= h {
			break
		}
	}
	if len(lines) > h {
		lines = lines[:h]
	}
	return lines
}
