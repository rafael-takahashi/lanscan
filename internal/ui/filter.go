package ui

import (
	"fmt"
	"strings"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/monitor"
)

// filter is one pane's search state. The two panes keep separate filters
// because they are read for different reasons: a device query narrows the
// inventory, an event query follows one host through its history.
type filter struct {
	query   string
	editing bool
}

func (f filter) active() bool { return f.query != "" }

// filterCursor marks where typing lands. An empty query still needs it, so
// that opening the prompt is visibly different from having closed it.
const filterCursor = "▏"

// label is the filter as it appears in a pane title. The counts are the point
// of it: a query that matches nothing must not look like an empty network.
func (f filter) label(shown, total int) string {
	if !f.editing && !f.active() {
		return ""
	}
	cursor := ""
	if f.editing {
		cursor = filterCursor
	}
	if !f.active() {
		return "  /" + cursor
	}
	return fmt.Sprintf("  /%s%s  %d/%d", f.query, cursor, shown, total)
}

// edit applies one keypress to the query. Enter keeps the query and leaves the
// prompt; esc abandons the filter entirely, which is the only way back to the
// unfiltered pane.
func (f filter) edit(key string) filter {
	switch key {
	case "enter":
		f.editing = false
	case "esc":
		return filter{}
	case "backspace":
		f.query = trimLastRune(f.query)
	case "ctrl+u":
		f.query = ""
	case " ":
		f.query += " "
	default:
		// Anything wider than a rune is a named key (arrows, function keys)
		// that must not end up in the query as literal text.
		if runes := []rune(key); len(runes) == 1 {
			f.query += key
		}
	}
	return f
}

func trimLastRune(s string) string {
	runes := []rune(s)
	if len(runes) == 0 {
		return s
	}
	return string(runes[:len(runes)-1])
}

// matchesQuery reports whether every whitespace-separated term appears in the
// text, case-insensitively. Terms are ANDed rather than treated as one string
// so a query can narrow along two axes at once ("apple offline"), which is
// what makes typing a second word worthwhile.
func matchesQuery(text, query string) bool {
	text = strings.ToLower(text)
	for _, term := range strings.Fields(strings.ToLower(query)) {
		if !strings.Contains(text, term) {
			return false
		}
	}
	return true
}

// deviceHaystack is everything a device can be searched by, including the
// derived labels the table and detail box show: a query should match what is
// on screen, not only the raw fields behind it.
//
// The watch list is part of that: making "watched" a search term gives a
// watched-only view through the filter that already exists, rather than needing
// a second key and a second kind of narrowing.
func deviceHaystack(d device.Device, watched watchlist) string {
	fields := []string{
		d.IP.String(), d.Hostname, d.Vendor, d.VendorLabel(), d.Type(),
		d.OSFamily(), string(d.Connection()), string(d.NameSource), d.Status.String(),
	}
	if len(d.MAC) == 6 {
		fields = append(fields, d.MAC.String())
	}
	if d.RandomizedMAC() {
		fields = append(fields, "randomized")
	}
	if d.IsGateway {
		fields = append(fields, "gateway")
	}
	if d.IsSelf {
		fields = append(fields, "self")
	}
	if watched.selected(d) {
		fields = append(fields, "watched")
	}
	for _, port := range d.OpenPorts {
		fields = append(fields, fmt.Sprint(port.Number), port.Name, port.Product)
	}
	return strings.Join(fields, " ")
}

// eventHaystack searches the rendered line plus the device behind it, so an
// event can be found by facts the line never printed - the vendor of the host
// that joined, say.
func eventHaystack(event monitor.Event, watched watchlist) string {
	entry := entryFor(event)
	text := entry.stamp + " " + entry.body
	if event.Device.IP.IsValid() {
		text += " " + deviceHaystack(event.Device, watched)
	}
	return text
}

// filterDevices and filterEvents return the input untouched for an empty
// query, so the unfiltered panes copy nothing on every frame.
func filterDevices(devices []device.Device, query string, watched watchlist) []device.Device {
	if query == "" {
		return devices
	}
	matches := make([]device.Device, 0, len(devices))
	for _, d := range devices {
		if matchesQuery(deviceHaystack(d, watched), query) {
			matches = append(matches, d)
		}
	}
	return matches
}

func filterEvents(events []monitor.Event, query string, watched watchlist) []monitor.Event {
	if query == "" {
		return events
	}
	matches := make([]monitor.Event, 0, len(events))
	for _, event := range events {
		if matchesQuery(eventHaystack(event, watched), query) {
			matches = append(matches, event)
		}
	}
	return matches
}
