package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/monitor"
	"github.com/rafael-takahashi/lanscan/internal/notify"
)

// An empty list is the unnarrowed state, so it must watch everything - the
// feature is opt-in and a session that never touches it behaves as before.
func TestEmptyWatchlistWatchesEverything(t *testing.T) {
	var w watchlist
	for _, d := range filterDeviceFixtures() {
		if !w.has(d) {
			t.Errorf("%s is not watched by an empty list", d.IP)
		}
		// It is watched, but the user chose nothing, so nothing may be marked.
		if w.selected(d) {
			t.Errorf("%s is marked as selected by an empty list", d.IP)
		}
	}
}

func TestWatchlistTogglesOneDevice(t *testing.T) {
	devices := filterDeviceFixtures()
	var w watchlist
	w.toggle(devices[1])

	if !w.has(devices[1]) || !w.selected(devices[1]) {
		t.Error("the toggled device is not watched")
	}
	if w.has(devices[0]) {
		t.Error("a narrowed list still watches an unselected device")
	}
	if w.count() != 1 {
		t.Errorf("count = %d, want 1", w.count())
	}
}

// Unselecting the last device must return to "watch everything" rather than
// leaving a non-empty list that silently means "watch nothing".
func TestUnselectingTheLastDeviceRestoresEverything(t *testing.T) {
	devices := filterDeviceFixtures()
	var w watchlist
	w.toggle(devices[1])
	w.toggle(devices[1])

	if w.count() != 0 {
		t.Fatalf("count = %d after toggling off, want 0", w.count())
	}
	for _, d := range devices {
		if !w.has(d) {
			t.Errorf("%s is not watched after the list emptied", d.IP)
		}
	}
}

// The monitor reads the list from its own goroutine while the next keypress
// would otherwise mutate it underneath.
func TestWatchlistSnapshotIsACopy(t *testing.T) {
	devices := filterDeviceFixtures()
	var w watchlist
	w.toggle(devices[1])

	snapshot := w.snapshot()
	w.toggle(devices[0])
	if len(snapshot) != 1 {
		t.Errorf("snapshot grew to %d as the list changed", len(snapshot))
	}

	delete(snapshot, devices[1].Key())
	if w.count() != 2 {
		t.Errorf("mutating the snapshot changed the list: count = %d", w.count())
	}
}

func TestSpaceTogglesTheSelectedRow(t *testing.T) {
	m := filterModel()
	m = press(m, "down") // the second fixture

	m = press(m, "space")
	if !m.watched.selected(m.devices[1]) {
		t.Fatal("space did not watch the selected row")
	}
	if got := m.watchedCount(); !strings.Contains(got, "1 watched") {
		t.Errorf("header count = %q, want the narrowing announced", got)
	}

	m = press(m, "space")
	if m.watched.count() != 0 {
		t.Error("space did not unwatch the row")
	}
}

// The log pane has no selection, so the key must do nothing there rather than
// act on whichever device the hidden device cursor is on.
func TestSpaceDoesNothingInTheLogPane(t *testing.T) {
	m := press(filterModel(), "tab", "space")
	if m.watched.count() != 0 {
		t.Errorf("space watched %d devices from the log pane", m.watched.count())
	}
}

// While the prompt is open, space is a query separator - that is what makes a
// two-word filter possible.
func TestSpaceIsQueryTextInsideTheFilterPrompt(t *testing.T) {
	m := press(filterModel(), "/", "a", "space", "b")
	if m.watched.count() != 0 {
		t.Error("typing a space into the prompt watched a device")
	}
	if m.deviceFilter.query != "a b" {
		t.Errorf("query = %q, want %q", m.deviceFilter.query, "a b")
	}
}

// The marker is what makes the narrowing visible in the table itself.
func TestWatchedRowsAreMarked(t *testing.T) {
	m := filterModel()
	m = press(m, "space")

	cells := deviceCells(m.devices[0], m.watched)
	if !strings.Contains(cells[1], watchMarker) {
		t.Errorf("watched row's marker cell = %q, want %q", cells[1], watchMarker)
	}
	if plain := deviceCells(m.devices[1], m.watched); strings.Contains(plain[1], watchMarker) {
		t.Errorf("unwatched row was marked: %q", plain[1])
	}
}

// Making "watched" a search term gives a watched-only view through the filter
// that already exists, instead of a second key and a second kind of narrowing.
func TestFilterFindsWatchedDevices(t *testing.T) {
	m := filterModel()
	m = press(m, "space") // watch the first fixture

	m = press(m, "/", "w", "a", "t", "c", "h", "e", "d", "enter")
	if got := m.visibleDevices(); len(got) != 1 || got[0].IP != m.devices[0].IP {
		t.Errorf("/watched matched %v, want only the watched device", hostnames(got))
	}
}

// Watching scopes the interruption, not the record: the log is where the user
// would notice a device they ought to have been watching.
func TestUnwatchedEventsStillReachTheLog(t *testing.T) {
	m := filterModel()
	m.notifier = notify.Notifier{Available: true, Enabled: true}
	m = press(m, "space")

	before := len(m.log)
	m.appendEvent(monitor.Event{Kind: monitor.EventJoin, At: time.Now(),
		Device: m.devices[1]})

	if len(m.log) != before+1 {
		t.Error("an unwatched join was dropped from the log")
	}
}

func TestNotificationsAreScopedToTheWatchlist(t *testing.T) {
	devices := filterDeviceFixtures()
	var w watchlist
	w.toggle(devices[0])

	cases := map[string]struct {
		d    device.Device
		want bool
	}{
		"watched":   {devices[0], true},
		"unwatched": {devices[1], false},
	}
	for name, tc := range cases {
		if got := w.has(tc.d); got != tc.want {
			t.Errorf("%s: has = %v, want %v", name, got, tc.want)
		}
	}
}
