package ui

import "github.com/charmbracelet/lipgloss"

// Colours are adaptive so the dashboard stays legible on light and dark
// terminal themes alike.
var (
	colFg      = lipgloss.AdaptiveColor{Light: "#1f2328", Dark: "#e6e6e6"}
	colMuted   = lipgloss.AdaptiveColor{Light: "#6b7280", Dark: "#8a8f98"}
	colAccent  = lipgloss.AdaptiveColor{Light: "#0550ae", Dark: "#7aa2f7"}
	colOnline  = lipgloss.AdaptiveColor{Light: "#1a7f37", Dark: "#9ece6a"}
	colOffline = lipgloss.AdaptiveColor{Light: "#b42318", Dark: "#f7768e"}
	colWarn    = lipgloss.AdaptiveColor{Light: "#9a6700", Dark: "#e0af68"}
	colBorder  = lipgloss.AdaptiveColor{Light: "#d0d7de", Dark: "#3b4261"}
)

var (
	styTitle = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	styMuted = lipgloss.NewStyle().Foreground(colMuted)
	styLabel = lipgloss.NewStyle().Foreground(colMuted)
	styValue = lipgloss.NewStyle().Foreground(colFg)

	styOnline  = lipgloss.NewStyle().Foreground(colOnline)
	styOffline = lipgloss.NewStyle().Foreground(colOffline)
	styWarn    = lipgloss.NewStyle().Foreground(colWarn)

	styHeader = lipgloss.NewStyle().Bold(true).Foreground(colMuted)

	// styWatch marks the devices singled out for probing and notifications.
	styWatch = lipgloss.NewStyle().Foreground(colAccent)

	// stySelected marks the highlighted row; the leading bar keeps it
	// distinguishable on terminals that render reverse video poorly.
	stySelected = lipgloss.NewStyle().Bold(true).Foreground(colAccent)

	styPane = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorder).
		Padding(0, 1)

	styPaneFocused = styPane.BorderForeground(colAccent)
)

// pane wraps content in a titled box of the given inner width and height.
func pane(title string, focused bool, width, height int, content string) string {
	// The title carries the pane's filter query, which the user can type to
	// any length; lipgloss widens rather than clips, so an untrimmed title
	// would push the box past the terminal edge.
	title = truncate(title, max(0, width-2)) // minus the pane's own padding
	s := styPane
	if focused {
		s = styPaneFocused
	}
	head := styTitle.Render(title)
	if !focused {
		head = styMuted.Bold(true).Render(title)
	}
	body := lipgloss.JoinVertical(lipgloss.Left, head, content)
	return s.Width(width).Height(height).Render(body)
}
