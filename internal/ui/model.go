// Package ui renders the live dashboard: devices on the left, an event log on
// the right.
package ui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/monitor"
	"github.com/rafael-takahashi/lanscan/internal/netif"
	"github.com/rafael-takahashi/lanscan/internal/notify"
)

// focus identifies which pane receives navigation keys.
type focus int

const (
	focusDevices focus = iota
	focusLog
)

// maxLogLines bounds the event log so a long-running session can't grow
// without limit.
const maxLogLines = 2000

// refreshInterval is how often the table is pulled from the monitor. Events
// arrive independently and immediately, so this only paces the numbers.
const refreshInterval = time.Second

// Model is the bubbletea model.
type Model struct {
	ctx      context.Context
	mon      *monitor.Monitor
	ifi      *netif.Iface
	notifier notify.Notifier

	devices []device.Device
	log     []monitor.Event

	focus    focus
	cursor   int  // selected device index
	logOff   int  // first visible log line
	logStick bool // keep the log pinned to the newest entry

	deviceFilter filter
	logFilter    filter

	watched watchlist

	width, height int
	ready         bool
	quitting      bool
}

// New builds the dashboard model.
func New(ctx context.Context, mon *monitor.Monitor, ifi *netif.Iface, n notify.Notifier) Model {
	return Model{ctx: ctx, mon: mon, ifi: ifi, notifier: n, logStick: true}
}

type (
	tickMsg     time.Time
	devicesMsg  []device.Device
	eventMsg    monitor.Event
	eventsDone  struct{}
	contextDone struct{}
)

func (m Model) Init() tea.Cmd {
	return tea.Batch(waitForEvent(m.mon.Events()), fetchDevices(m.ctx, m.mon), tick(), waitForCtx(m.ctx))
}

func tick() tea.Cmd {
	return tea.Tick(refreshInterval, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func waitForEvent(ch <-chan monitor.Event) tea.Cmd {
	return func() tea.Msg {
		e, ok := <-ch
		if !ok {
			return eventsDone{}
		}
		return eventMsg(e)
	}
}

func fetchDevices(ctx context.Context, mon *monitor.Monitor) tea.Cmd {
	return func() tea.Msg { return devicesMsg(mon.Devices(ctx)) }
}

// waitForCtx lets a cancelled context (Ctrl-C handled upstream, or a failed
// monitor) tear the UI down cleanly.
func waitForCtx(ctx context.Context) tea.Cmd {
	return func() tea.Msg {
		<-ctx.Done()
		return contextDone{}
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height, m.ready = msg.Width, msg.Height, true
	case tea.KeyMsg:
		return m.handleKey(msg)
	case tickMsg:
		return m, tea.Batch(fetchDevices(m.ctx, m.mon), tick())
	case devicesMsg:
		m.setDevices(msg)
	case eventMsg:
		m.appendEvent(monitor.Event(msg))
		return m, waitForEvent(m.mon.Events())
	case eventsDone, contextDone:
		m.quitting = true
		return m, tea.Quit
	}
	return m, nil
}

func (m *Model) setDevices(devices []device.Device) {
	m.devices = devices
	m.cursor = clamp(m.cursor, 0, max(0, len(m.visibleDevices())-1))
}

// visibleDevices and visibleLog are what every reader must go through -
// rows, detail box, cursor, scrolling - so that a filtered pane navigates
// within its matches instead of around invisible entries.
func (m Model) visibleDevices() []device.Device {
	return filterDevices(m.devices, m.deviceFilter.query, m.watched)
}

func (m Model) visibleLog() []monitor.Event {
	return filterEvents(m.log, m.logFilter.query, m.watched)
}

// activeFilter is the filter belonging to the focused pane; "/" and the keys
// that follow it always act on whichever pane the user is looking at.
func (m *Model) activeFilter() *filter {
	if m.focus == focusDevices {
		return &m.deviceFilter
	}
	return &m.logFilter
}

func (m *Model) appendEvent(e monitor.Event) {
	m.log = append(m.log, e)
	if len(m.log) > maxLogLines {
		m.log = m.log[len(m.log)-maxLogLines:]
		m.logOff = max(0, m.logOff-1)
	}
	m.notifyFor(e)
}

// toggleNotifications switches desktop alerts at runtime, so a burst of
// arrivals can be silenced without leaving the dashboard or losing any of the
// log. It confirms itself with a log line, because the only other evidence of
// the change would be notifications that never arrive.
//
// The key does nothing when notify-send is missing: there is no state to
// toggle, and the footer already says so.
func (m *Model) toggleNotifications() {
	if !m.notifier.Available {
		return
	}
	on := m.notifier.SetEnabled(!m.notifier.Enabled)
	m.appendEvent(monitor.Event{Kind: monitor.EventInfo, At: time.Now(),
		Text: "desktop notifications " + onOff(on)})
}

// toggleWatch adds or removes the selected device. The list is held here rather
// than in the monitor so the marker appears on the keystroke instead of on the
// next snapshot a second later; the monitor is told separately, and keeps its
// copy only to gate probes.
func (m *Model) toggleWatch() tea.Cmd {
	devices := m.visibleDevices()
	if m.focus != focusDevices || m.cursor >= len(devices) {
		return nil
	}
	m.watched.toggle(devices[m.cursor])
	return pushWatched(m.ctx, m.mon, m.watched.snapshot())
}

// pushWatched hands the list to the monitor as a command rather than calling
// straight through, so a busy state machine can never block the key loop.
func pushWatched(ctx context.Context, mon *monitor.Monitor, keys map[string]bool) tea.Cmd {
	return func() tea.Msg {
		mon.SetWatched(ctx, keys)
		return nil
	}
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// notifyFor mirrors join/leave events to the desktop, so alerts still land
// when the dashboard isn't the focused window.
//
// A narrowed watch list scopes the interruption only. The event is still in the
// log either way: the log is the record, and it is where the user would notice
// a device they ought to have been watching.
func (m *Model) notifyFor(e monitor.Event) {
	if !m.watched.has(e.Device) {
		return
	}
	switch e.Kind {
	case monitor.EventJoin:
		m.notifier.Send("Device connected", describe(e.Device))
	case monitor.EventLeave:
		m.notifier.Send("Device disconnected", describe(e.Device))
	}
}

func describe(d device.Device) string {
	s := d.IP.String()
	if l := d.Label(); l != "" && l != s {
		s += " — " + l
	}
	if len(d.MAC) == 6 {
		s += "\n" + d.MAC.String()
	}
	return s
}

// pageStep is how far ctrl+up/ctrl+down travel: one screenful of the focused pane,
// less a line of overlap so the reader keeps a landmark across the jump. A
// fixed step would undershoot a tall terminal and overshoot a short one.
func (m Model) pageStep() int {
	if m.focus == focusDevices {
		return max(1, m.deviceRowsVisible()-1)
	}
	return max(1, m.logPageEntries()-1)
}

// halfPageStep backs ctrl+u/ctrl+d, which move far enough to be quick while
// leaving half the screen in place to read against.
func (m Model) halfPageStep() int { return max(1, m.pageStep()/2) }

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	// While the prompt is open every printable key is query text, so the
	// navigation and quit bindings have to stand down - "q" is a search term
	// there, not an exit.
	if f := m.activeFilter(); f.editing {
		// Tab still changes panes: it is the one binding worth keeping, since
		// swallowing it strands the query being typed in the wrong pane.
		if key == "tab" {
			f.editing = false
			m.focus = 1 - m.focus
			return m, nil
		}
		*f = f.edit(key)
		m.clampToFilter()
		return m, nil
	}
	switch {
	case key == "esc" && m.activeFilter().active():
		// Esc clears the filter before it quits, so the pane can be restored
		// without leaving the dashboard.
		*m.activeFilter() = filter{}
		m.clampToFilter()
	case isQuitKey(key):
		m.quitting = true
		return m, tea.Quit
	case key == "/":
		m.activeFilter().editing = true
	case key == "n":
		m.toggleNotifications()
	case key == " ":
		// Sequenced deliberately: toggleWatch mutates m, and the order in which
		// a return statement's operands are evaluated is not specified.
		cmd := m.toggleWatch()
		return m, cmd
	case key == "tab":
		m.focus = 1 - m.focus
	default:
		m.navigate(key)
	}
	return m, nil
}

// clampToFilter keeps the cursor and the log offset inside the match set,
// which shrinks and grows under them with every keystroke.
func (m *Model) clampToFilter() {
	m.cursor = clamp(m.cursor, 0, max(0, len(m.visibleDevices())-1))
	m.logOff = clamp(m.logOff, 0, m.maxLogOffset())
}

func isQuitKey(key string) bool {
	return key == "q" || key == "ctrl+c" || key == "esc"
}

func (m *Model) navigate(key string) {
	switch key {
	case "up", "k":
		m.move(-1)
	case "down", "j":
		m.move(1)
	case "ctrl+up", "ctrl+b":
		m.move(-m.pageStep())
	case "ctrl+down", "ctrl+f":
		m.move(m.pageStep())
	case "ctrl+u":
		m.move(-m.halfPageStep())
	case "ctrl+d":
		m.move(m.halfPageStep())
	case "home", "g":
		m.moveToStart()
	case "end", "G":
		m.moveToEnd()
	}
}

func (m *Model) move(delta int) {
	if m.focus == focusDevices {
		m.cursor = clamp(m.cursor+delta, 0, max(0, len(m.visibleDevices())-1))
		return
	}
	m.scrollLog(delta)
}

// maxLogOffset is the furthest the log can usefully scroll: the first entry of
// the last screenful. Beyond it the pane would show blank space under the
// newest entry, so those offsets are not positions at all.
//
// It has to be measured in rendered lines rather than entries, because a long
// event wraps onto several - a dozen wrapped errors overflow the pane just as
// forty short joins do, and counting entries would call that unscrollable.
func (m Model) maxLogOffset() int {
	height, width := m.logHeight(), m.logWidth()
	events := m.visibleLog()
	lines := 0
	for i := len(events) - 1; i >= 0; i-- {
		lines += len(entryFor(events[i]).render(width))
		if lines >= height {
			return i
		}
	}
	return 0
}

// logPageEntries is how many entries the pane currently shows. A page has to
// be counted in entries because that is the unit logOff advances in, while the
// pane's capacity is in lines - a handful of wrapped errors fill it as
// completely as a screenful of short joins.
func (m Model) logPageEntries() int {
	events, height, width := m.visibleLog(), m.logHeight(), m.logWidth()
	top := m.logOff
	if m.logStick {
		top = m.maxLogOffset()
	}
	top = clamp(top, 0, max(0, len(events)-1))
	lines, entries := 0, 0
	for i := top; i < len(events) && lines < height; i++ {
		lines += len(entryFor(events[i]).render(width))
		entries++
	}
	return max(1, entries)
}

// scrollLog moves the log viewport. The offset is resynchronised with the
// bottom first, because a pinned log follows the newest entry rather than
// logOff; without this the first keypress after a pinned stretch jumps to
// wherever the offset happened to be left.
func (m *Model) scrollLog(delta int) {
	bottom := m.maxLogOffset()
	if m.logStick {
		m.logOff = bottom
	}
	m.logOff = clamp(m.logOff+delta, 0, bottom)
	// Scrolling away from the newest entry unpins the log; scrolling back to
	// the bottom re-pins it.
	m.logStick = m.logOff >= bottom
}

func (m *Model) moveToStart() {
	if m.focus == focusDevices {
		m.cursor = 0
		return
	}
	m.logOff = 0
	m.logStick = false
}

func (m *Model) moveToEnd() {
	if m.focus == focusDevices {
		m.cursor = max(0, len(m.visibleDevices())-1)
		return
	}
	m.logOff = m.maxLogOffset()
	m.logStick = true
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
