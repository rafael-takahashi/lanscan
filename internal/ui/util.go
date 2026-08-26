package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// truncate cuts s to at most w display cells. Styled strings carry ANSI escape
// sequences that must not be sliced through, so those are handed to lipgloss,
// which understands them; plain strings get an ellipsis to mark the cut.
func truncate(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= w {
		return s
	}
	if strings.ContainsRune(s, '\x1b') {
		return lipgloss.NewStyle().MaxWidth(w).Render(s)
	}
	r := []rune(s)
	for len(r) > 0 && lipgloss.Width(string(r)+"…") > w {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}

// pad renders s in a fixed-width, left-aligned cell.
func pad(s string, w int) string {
	s = truncate(s, w)
	if d := w - lipgloss.Width(s); d > 0 {
		s += strings.Repeat(" ", d)
	}
	return s
}

// clamp constrains v to [lo, hi].
func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// fill pads a block of lines out to exactly n lines so panes keep their height
// regardless of how much content they hold.
func fill(lines []string, n int) string {
	for len(lines) < n {
		lines = append(lines, "")
	}
	return strings.Join(lines[:n], "\n")
}
