package ui

import "github.com/rafael-takahashi/lanscan/internal/device"

// watchlist is the set of devices the user has singled out for attention. It
// scopes two things: which devices keep being probed after they arrive, and
// which ones interrupt with a desktop notification.
//
// An empty list means no narrowing has been asked for, so everything is
// watched. That keeps the feature opt-in - a fresh session behaves exactly as
// it did before - and removes the need for a separate mode toggle: selecting
// the first device is what turns the narrowing on.
type watchlist struct {
	keys map[string]bool
}

func (w watchlist) count() int { return len(w.keys) }

// has reports whether a device deserves attention.
func (w watchlist) has(d device.Device) bool {
	return len(w.keys) == 0 || w.keys[d.Key()]
}

// selected is has() without the empty-means-all rule, for the marker column:
// an unnarrowed list must render no markers at all rather than mark every row.
func (w watchlist) selected(d device.Device) bool {
	return w.keys[d.Key()]
}

// toggle adds or removes a device. Removal deletes the entry rather than
// storing false, so unselecting the last device empties the list back to
// "watch everything" instead of silently meaning "watch nothing".
func (w *watchlist) toggle(d device.Device) {
	key := d.Key()
	if w.keys[key] {
		delete(w.keys, key)
		return
	}
	if w.keys == nil {
		w.keys = map[string]bool{}
	}
	w.keys[key] = true
}

// snapshot is a copy, because the monitor reads the list from its own goroutine
// while the next keypress here would otherwise mutate it underneath.
func (w watchlist) snapshot() map[string]bool {
	copied := make(map[string]bool, len(w.keys))
	for key := range w.keys {
		copied[key] = true
	}
	return copied
}
