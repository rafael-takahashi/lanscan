package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"lanscan/internal/device"
	"lanscan/internal/monitor"
)

// Layout constants. The left pane gets the larger share because the device
// table carries more columns than the log needs.
const (
	leftShare    = 0.62
	minPaneWidth = 28
	detailHeight = 8 // lines reserved at the foot of the device pane
	minHeight    = 12
	minWidth     = 60
	// minTableHeight is the fewest rows worth showing before the detail box
	// stops earning its space.
	minTableHeight  = 3
	selectionMarker = "▎"
)

func (m Model) View() string {
	switch {
	case m.quitting:
		return ""
	case !m.ready:
		return styMuted.Render("starting…")
	case m.width < minWidth || m.height < minHeight:
		return styWarn.Render(fmt.Sprintf("terminal too small (need at least %d×%d)", minWidth, minHeight))
	default:
		return m.dashboard()
	}
}

func (m Model) dashboard() string {
	paneHeight := m.height - 2 // one line each for header and footer
	leftWidth := clamp(int(float64(m.width)*leftShare), minPaneWidth, m.width-minPaneWidth)
	rightWidth := m.width - leftWidth

	// A pane's border costs 2 cells and its padding another 2.
	devices := pane("Devices", m.focus == focusDevices, leftWidth-2, paneHeight-2,
		m.devicePane(leftWidth-4, paneHeight-3))
	events := pane("Events", m.focus == focusLog, rightWidth-2, paneHeight-2,
		m.logPane(rightWidth-4, paneHeight-3))

	return lipgloss.JoinVertical(lipgloss.Left,
		m.header(),
		lipgloss.JoinHorizontal(lipgloss.Top, devices, events),
		m.footer(),
	)
}

func (m Model) header() string {
	online, total := 0, len(m.devices)
	for _, d := range m.devices {
		if d.Status == device.Online {
			online++
		}
	}
	left := styTitle.Render("lanscan") + styMuted.Render(
		fmt.Sprintf("  %s on %s", m.ifi.Prefix, m.ifi.Name))
	right := fmt.Sprintf("%s  %s",
		styOnline.Render(fmt.Sprintf("%d online", online)),
		styMuted.Render(fmt.Sprintf("%d known", total)))
	return spread(left, right, m.width)
}

func (m Model) footer() string {
	keys := []string{"tab pane", "↑/↓ move", "q quit"}
	hint := styMuted.Render(strings.Join(keys, "  ·  "))
	note := ""
	if !m.notifier.Enabled {
		note = styWarn.Render("notify-send unavailable")
	}
	return spread(hint, note, m.width)
}

// spread renders left and right text on one line, separated by filler.
func spread(left, right string, width int) string {
	gap := width - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 1 {
		return truncate(left, width)
	}
	return left + strings.Repeat(" ", gap) + right
}

func (m Model) devicePane(w, h int) string {
	// A detail box only earns its space once the table has room to be useful.
	tableHeight := h - detailHeight
	showDetail := tableHeight >= minTableHeight
	if !showDetail {
		tableHeight = h
	}
	table := fill(m.deviceRows(w, tableHeight), tableHeight)
	if !showDetail {
		return table
	}
	return table + "\n" + m.detail(w, detailHeight)
}

func (m Model) deviceRows(w, tableHeight int) []string {
	cols := layoutColumns(w)
	lines := []string{styHeader.Render(renderRow(cols, headerCells()))}
	if len(m.devices) == 0 {
		return append(lines, styMuted.Render("no devices seen yet — first sweep in progress"))
	}
	visible := tableHeight - 1 // minus the header line
	for i := scrollStart(m.cursor, visible); i < len(m.devices) && len(lines) <= visible; i++ {
		lines = append(lines, truncate(m.deviceRow(cols, i), w))
	}
	return lines
}

// scrollStart keeps the cursor in view by scrolling only once it would fall
// past the last visible row.
func scrollStart(cursor, visible int) int {
	if cursor < visible {
		return 0
	}
	return cursor - visible + 1
}

func (m Model) deviceRow(cols []column, index int) string {
	row := renderRow(cols, deviceCells(m.devices[index]))
	if index == m.cursor && m.focus == focusDevices {
		return stySelected.Render(selectionMarker) + row
	}
	return " " + row
}

// column describes one table column and how it grows with available width.
type column struct {
	title  string
	width  int
	weight int // share of leftover width; 0 means fixed
}

func layoutColumns(w int) []column {
	cols := baseColumns()
	fixed, weights := 0, 0
	for _, c := range cols {
		fixed += c.width + 1 // trailing separator space
		weights += c.weight
	}
	// The leading selection marker costs one more cell.
	spare := w - fixed - 1
	if spare >= 0 {
		return growColumns(cols, spare, weights)
	}
	return dropColumns(cols, spare)
}

// growColumns hands leftover width to the columns whose content varies most.
func growColumns(cols []column, spare, weights int) []column {
	if spare == 0 || weights == 0 {
		return cols
	}
	for i := range cols {
		if cols[i].weight > 0 {
			cols[i].width += spare * cols[i].weight / weights
		}
	}
	return cols
}

// dropColumns sheds the least important columns, from the right, until the
// remainder fits. Three columns is the floor worth rendering.
func dropColumns(cols []column, spare int) []column {
	for spare < 0 && len(cols) > 3 {
		spare += cols[len(cols)-1].width + 1
		cols = cols[:len(cols)-1]
	}
	return cols
}

func baseColumns() []column {
	return []column{
		{title: "", width: 1},
		{title: "IP", width: 15},
		{title: "NAME", width: 8, weight: 3},
		{title: "VENDOR", width: 6, weight: 3},
		{title: "TYPE", width: 6, weight: 4},
		{title: "LINK", width: 8}, // fits "Ethernet"
		{title: "LAT", width: 6},  // fits "0.00ms" / "15.2ms"
	}
}

func renderRow(cols []column, cells []string) string {
	var b strings.Builder
	for i, c := range cols {
		if i >= len(cells) {
			break
		}
		b.WriteString(pad(cells[i], c.width))
		b.WriteByte(' ')
	}
	return strings.TrimRight(b.String(), " ")
}

func headerCells() []string {
	return []string{"", "IP", "NAME", "VENDOR", "TYPE", "LINK", "LAT"}
}

func deviceCells(d device.Device) []string {
	return []string{
		statusMark(d),
		d.IP.String(),
		firstNonEmpty(d.Hostname, "—"),
		d.VendorLabel(),
		firstNonEmpty(d.Type(), "—"),
		firstNonEmpty(string(d.Connection()), "—"),
		latency(d),
	}
}

func statusMark(d device.Device) string {
	if d.Status == device.Online {
		return styOnline.Render("●")
	}
	return styOffline.Render("○")
}

func latency(d device.Device) string {
	if d.LatencyMS < 0 {
		return "—"
	}
	if d.LatencyMS < 10 {
		return fmt.Sprintf("%.2fms", d.LatencyMS)
	}
	return fmt.Sprintf("%.1fms", d.LatencyMS)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// detail renders everything about the selected device that doesn't fit in a
// table column.
func (m Model) detail(w, h int) string {
	rule := styMuted.Render(strings.Repeat("─", max(0, w)))
	if len(m.devices) == 0 || m.cursor >= len(m.devices) {
		return fill([]string{rule}, h)
	}
	selected := m.devices[m.cursor]
	lines := []string{
		rule,
		field("MAC", macDetail(selected), w),
		field("OS", firstNonEmpty(selected.OSFamily(), "unknown"), w),
		field("Ports", ports(selected), w),
		field("Seen", seen(selected), w),
	}
	return fill(lines, h)
}

func macDetail(d device.Device) string {
	if len(d.MAC) != 6 {
		return "—"
	}
	if d.RandomizedMAC() {
		return d.MAC.String() + styWarn.Render("  (randomized)")
	}
	return d.MAC.String()
}

func field(label, value string, w int) string {
	const labelW = 7
	return truncate(styLabel.Render(pad(label, labelW))+styValue.Render(value), w)
}

func ports(d device.Device) string {
	switch {
	case len(d.OpenPorts) > 0:
		return joinPorts(d.OpenPorts)
	case d.DeepRunning:
		return styMuted.Render("deep scan running…")
	case d.DeepScanned:
		return "none open"
	case d.IsSelf:
		return "—"
	default:
		return styMuted.Render("not scanned yet")
	}
}

func joinPorts(open []device.Port) string {
	labels := make([]string, 0, len(open))
	for _, port := range open {
		label := fmt.Sprint(port.Number)
		if port.Name != "" {
			label += "/" + port.Name
		}
		labels = append(labels, label)
	}
	return strings.Join(labels, ", ")
}

func seen(d device.Device) string {
	if d.Status == device.Online {
		return "since " + d.FirstSeen.Format("15:04:05") + "  ·  " + ago(d.LastSeen) + " ago"
	}
	return "last " + d.LastSeen.Format("15:04:05") + "  ·  " + ago(d.LastSeen) + " ago"
}

func ago(t time.Time) string {
	d := time.Since(t).Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
}

// logHeight is the number of event lines currently visible.
func (m Model) logHeight() int { return max(1, m.height-2-3) }

func (m Model) logPane(w, h int) string {
	if len(m.log) == 0 {
		return fill([]string{styMuted.Render("no events yet")}, h)
	}
	off := m.logOff
	if m.logStick {
		off = max(0, len(m.log)-h)
	}
	off = clamp(off, 0, max(0, len(m.log)-1))

	lines := make([]string, 0, h)
	for i := off; i < len(m.log) && len(lines) < h; i++ {
		lines = append(lines, truncate(renderEvent(m.log[i], w), w))
	}
	return fill(lines, h)
}

func renderEvent(e monitor.Event, w int) string {
	ts := styMuted.Render(e.At.Format("15:04:05"))
	switch e.Kind {
	case monitor.EventJoin:
		return ts + " " + styOnline.Render("▲ joined ") + eventTarget(e)
	case monitor.EventLeave:
		return ts + " " + styOffline.Render("▼ left   ") + eventTarget(e)
	case monitor.EventError:
		return ts + " " + styOffline.Render("! ") + e.Text
	default:
		return ts + " " + styMuted.Render("· "+e.Text)
	}
}

func eventTarget(e monitor.Event) string {
	s := e.Device.IP.String()
	if l := e.Device.Label(); l != "" && l != s {
		s += styMuted.Render(" — " + l)
	}
	return s
}
