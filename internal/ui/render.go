package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/rafael-takahashi/lanscan/internal/device"
)

// Layout constants. The left pane gets the larger share because the device
// table carries more columns than the log needs.
const (
	// The log wraps rather than truncating, so it tolerates a narrower pane
	// than the table, which cannot wrap.
	leftShare    = 0.68
	minPaneWidth = 28
	detailHeight = 8 // rule plus six fields, at the foot of the device pane
	minHeight    = 12
	minWidth     = 60
	// minTableHeight is the fewest rows worth showing before the detail box
	// stops earning its space.
	minTableHeight  = 3
	selectionMarker = "▎"
	// watchMarker is a diamond rather than another dot, so it cannot be
	// mistaken for the round status light beside it.
	watchMarker = "◆"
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
	leftWidth, rightWidth := m.paneWidths()

	// A pane's border costs 2 cells and its padding another 2.
	devices := pane(m.deviceTitle(), m.focus == focusDevices, leftWidth-2, paneHeight-2,
		m.devicePane(leftWidth-4, paneHeight-3))
	events := pane(m.logTitle(), m.focus == focusLog, rightWidth-2, paneHeight-2,
		m.logPane(rightWidth-4, paneHeight-3))

	return lipgloss.JoinVertical(lipgloss.Left,
		m.header(),
		lipgloss.JoinHorizontal(lipgloss.Top, devices, events),
		m.footer(),
	)
}

// The pane titles carry their filter, because a narrowed pane that looks like
// a full one is the one way this feature can mislead.
func (m Model) deviceTitle() string {
	return "Devices" + m.deviceFilter.label(len(m.visibleDevices()), len(m.devices))
}

func (m Model) logTitle() string {
	return "Events" + m.logFilter.label(len(m.visibleLog()), len(m.log))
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
	right := m.watchedCount() + fmt.Sprintf("%s  %s",
		styOnline.Render(fmt.Sprintf("%d online", online)),
		styMuted.Render(fmt.Sprintf("%d known", total)))
	return spread(left, right, m.width)
}

// watchedCount announces the narrowing, which is otherwise only visible as row
// markers the user has to go looking for. Silent when nothing is selected,
// since an unnarrowed session is the ordinary case.
func (m Model) watchedCount() string {
	if m.watched.count() == 0 {
		return ""
	}
	return styWatch.Render(fmt.Sprintf("%d watched", m.watched.count())) + "  "
}

func (m Model) footer() string {
	keys := []string{"tab pane", "^↑/^↓ page", "/ filter", "space watch", "n notify", "q quit"}
	hint := styMuted.Render(strings.Join(keys, "  ·  "))
	return spread(hint, m.notifyNote(), m.width)
}

// notifyNote reports notifications only when they are not arriving, and says
// which of the two reasons applies: one the user chose and can undo with "n",
// one they cannot.
func (m Model) notifyNote() string {
	switch {
	case !m.notifier.Available:
		return styWarn.Render("notify-send unavailable")
	case !m.notifier.Enabled:
		return styMuted.Render("notifications off")
	default:
		return ""
	}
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
	tableHeight, showDetail := tableSplit(h)
	devices := m.visibleDevices()
	table := fill(m.deviceRows(devices, w, tableHeight), tableHeight)
	if !showDetail {
		return table
	}
	return table + "\n" + m.detail(devices, w, detailHeight)
}

// tableSplit divides the device pane between table and detail box. The box
// only earns its space once the table has room left to be useful.
func tableSplit(h int) (tableHeight int, showDetail bool) {
	if h-detailHeight >= minTableHeight {
		return h - detailHeight, true
	}
	return h, false
}

// deviceRowsVisible is the number of device rows on screen. Paging needs it,
// so it reproduces the height dashboard hands to devicePane.
func (m Model) deviceRowsVisible() int {
	tableHeight, _ := tableSplit(m.height - 5) // header, footer, border, title
	return max(1, tableHeight-1)               // minus the column header line
}

func (m Model) deviceRows(devices []device.Device, w, tableHeight int) []string {
	cols := layoutColumns(w, devices, m.watched)
	lines := []string{styHeader.Render(renderRow(cols, headerCells()))}
	if len(devices) == 0 {
		return append(lines, styMuted.Render(m.emptyDeviceNote()))
	}
	visible := tableHeight - 1 // minus the header line
	for i := scrollStart(m.cursor, visible); i < len(devices) && len(lines) <= visible; i++ {
		lines = append(lines, truncate(m.deviceRow(cols, devices, i), w))
	}
	return lines
}

// emptyDeviceNote distinguishes a network we haven't seen yet from a query
// that excluded everything - the same blank table means opposite things.
func (m Model) emptyDeviceNote() string {
	if m.deviceFilter.active() {
		return "no devices match this filter"
	}
	return "no devices seen yet — first sweep in progress"
}

// scrollStart keeps the cursor in view by scrolling only once it would fall
// past the last visible row.
func scrollStart(cursor, visible int) int {
	if cursor < visible {
		return 0
	}
	return cursor - visible + 1
}

func (m Model) deviceRow(cols []column, devices []device.Device, index int) string {
	row := renderRow(cols, deviceCells(devices[index], m.watched))
	if index == m.cursor && m.focus == focusDevices {
		return stySelected.Render(selectionMarker) + row
	}
	return " " + row
}

// column describes one table column and the range it may occupy. Fixed widths
// don't work here: an IP is 12 cells on one network and 15 on another, and a
// column padded to its worst case steals room from the one column that holds
// arbitrary text (NAME).
type column struct {
	title  string
	width  int // current, always between min and max
	min    int
	max    int
	weight int // share of leftover width; 0 means it never grows past content
}

// baseColumns declares the bounds. Vendor and type are tightly bounded now
// that their labels are short, so spare width goes to NAME.
func baseColumns() []column {
	return []column{
		{title: "", min: 1, max: 1}, // status dot
		{title: "", min: 1, max: 1}, // watch marker
		{title: "IP", min: 9, max: 15},
		{title: "NAME", min: 4, max: 28, weight: 6},
		{title: "VENDOR", min: 6, max: 14, weight: 1}, // fits "randomized"
		{title: "TYPE", min: 4, max: 14, weight: 1},   // fits "Phone/tablet"
		{title: "LINK", min: 4, max: 8},               // fits "Ethernet"
		{title: "LAT", min: 3, max: 7},                // fits "0.42ms"
	}
}

// layoutColumns sizes the table to the rows it will actually show, then fits
// the result to the available width.
func layoutColumns(w int, devices []device.Device, watched watchlist) []column {
	cols := baseColumns()
	sizeToContent(cols, devices, watched)
	if spare := w - totalWidth(cols); spare >= 0 {
		return growColumns(cols, spare)
	}
	cols = shrinkColumns(cols, w)
	return dropColumns(cols, w-totalWidth(cols))
}

// totalWidth counts each column plus its trailing separator, and the leading
// selection marker.
func totalWidth(cols []column) int {
	total := 1
	for _, c := range cols {
		total += c.width + 1
	}
	return total
}

func sizeToContent(cols []column, devices []device.Device, watched watchlist) {
	for i := range cols {
		cols[i].width = clamp(lipgloss.Width(cols[i].title), cols[i].min, cols[i].max)
	}
	for _, d := range devices {
		widenFor(cols, deviceCells(d, watched))
	}
}

func widenFor(cols []column, cells []string) {
	for i := range cols {
		if i >= len(cells) {
			return
		}
		if cell := lipgloss.Width(cells[i]); cell > cols[i].width {
			cols[i].width = min(cell, cols[i].max)
		}
	}
}

// growColumns hands leftover width to the columns whose content varies most,
// never past their maximum - trailing whitespace reads better than a column
// stretched far wider than anything in it.
func growColumns(cols []column, spare int) []column {
	weights := 0
	for _, c := range cols {
		weights += c.weight
	}
	if spare == 0 || weights == 0 {
		return cols
	}
	for i := range cols {
		if cols[i].weight == 0 {
			continue
		}
		cols[i].width = min(cols[i].width+spare*cols[i].weight/weights, cols[i].max)
	}
	return cols
}

// shrinkColumns reclaims width from the flexible columns before any column is
// dropped: a truncated name is far better than a missing latency reading.
func shrinkColumns(cols []column, w int) []column {
	for over := totalWidth(cols) - w; over > 0; over = totalWidth(cols) - w {
		widest := widestShrinkable(cols)
		if widest < 0 {
			return cols
		}
		cols[widest].width--
	}
	return cols
}

// widestShrinkable picks the least important column that still has room to
// give: weight declares how much a column benefits from extra width, so the
// lowest weight surrenders first. Without this the widest column is squeezed,
// which is exactly backwards - NAME is widest precisely because it holds the
// most identifying text.
func widestShrinkable(cols []column) int {
	found, bestWeight, bestWidth := -1, 0, 0
	for i, c := range cols {
		if c.weight == 0 || c.width <= c.min {
			continue
		}
		if found < 0 || c.weight < bestWeight || (c.weight == bestWeight && c.width > bestWidth) {
			found, bestWeight, bestWidth = i, c.weight, c.width
		}
	}
	return found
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
	return []string{"", "", "IP", "NAME", "VENDOR", "TYPE", "LINK", "LAT"}
}

func deviceCells(d device.Device, watched watchlist) []string {
	return []string{
		statusMark(d),
		watchMark(d, watched),
		d.IP.String(),
		firstNonEmpty(d.Hostname, "—"),
		d.VendorLabel(),
		firstNonEmpty(d.Type(), "—"),
		firstNonEmpty(string(d.Connection()), "—"),
		latency(d),
	}
}

// watchMark is blank for every row while nothing is selected: a marker on all
// of them would be true - an empty list watches everything - but would read as
// a decision the user never made.
func watchMark(d device.Device, watched watchlist) string {
	if !watched.selected(d) {
		return " "
	}
	return styWatch.Render(watchMarker)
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
func (m Model) detail(devices []device.Device, w, h int) string {
	rule := styMuted.Render(strings.Repeat("─", max(0, w)))
	if len(devices) == 0 || m.cursor >= len(devices) {
		return fill([]string{rule}, h)
	}
	selected := devices[m.cursor]
	// The detail pane carries the full values the table had to abbreviate.
	lines := []string{
		rule,
		field("MAC", macDetail(selected), w),
		field("Vendor", selected.VendorDetail(), w),
		field("Type", firstNonEmpty(selected.Type(), "unknown"), w),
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

// paneWidths splits the terminal between the two panes.
func (m Model) paneWidths() (left, right int) {
	left = clamp(int(float64(m.width)*leftShare), minPaneWidth, m.width-minPaneWidth)
	return left, m.width - left
}

// logHeight is the number of event lines currently visible.
func (m Model) logHeight() int { return max(1, m.height-2-3) }

// logWidth is the text width inside the log pane, matching what dashboard
// hands to logPane. Scrolling needs it because the width decides how entries
// wrap, and wrapping decides how many lines each one occupies.
func (m Model) logWidth() int {
	_, right := m.paneWidths()
	return max(1, right-4)
}
