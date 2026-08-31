package ui

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/monitor"
	"github.com/rafael-takahashi/lanscan/internal/notify"
)

// The "n" key mutes desktop alerts without disturbing the dashboard: the log
// keeps every join and leave, they just stop interrupting.
func TestNotificationToggle(t *testing.T) {
	m := filterModel()
	m.notifier = notify.Notifier{Available: true, Enabled: true}

	m = press(m, "n")
	if m.notifier.Enabled {
		t.Fatal("n did not mute notifications")
	}
	if note := m.notifyNote(); !strings.Contains(note, "off") {
		t.Errorf("footer = %q, want it to report the mute", note)
	}
	// The change is only otherwise visible as alerts that never arrive.
	last := m.log[len(m.log)-1]
	if last.Kind != monitor.EventInfo || !strings.Contains(last.Text, "off") {
		t.Errorf("log line = %+v, want a confirmation of the mute", last)
	}

	if m = press(m, "n"); !m.notifier.Enabled {
		t.Error("n did not unmute")
	}
	if note := m.notifyNote(); note != "" {
		t.Errorf("footer = %q, want silence while notifications work", note)
	}
}

// A muted dashboard still logs and still watches; only the desktop alert is
// suppressed, and by the notifier itself.
func TestMutedModelStillLogsJoins(t *testing.T) {
	m := filterModel()
	m.notifier = notify.Notifier{Available: true, Enabled: true}
	m = press(m, "n")

	before := len(m.log)
	m.appendEvent(monitor.Event{Kind: monitor.EventJoin, At: time.Now(),
		Device: device.Device{IP: netip.MustParseAddr("192.168.18.7")}})

	if len(m.log) != before+1 {
		t.Error("a join was dropped from the log while muted")
	}
}

// Without notify-send there is no state to toggle, and the footer says so
// rather than offering a switch that cannot work.
func TestNotificationToggleIsInertWithoutNotifySend(t *testing.T) {
	m := filterModel()
	m.notifier = notify.Notifier{Available: false}

	before := len(m.log)
	m = press(m, "n")

	if m.notifier.Enabled {
		t.Error("notifications were enabled without notify-send")
	}
	if len(m.log) != before {
		t.Error("an inert key still wrote to the log")
	}
	if note := m.notifyNote(); !strings.Contains(note, "unavailable") {
		t.Errorf("footer = %q, want the missing command reported", note)
	}
}

// While the filter prompt is open, n is a search term.
func TestNotificationKeyIsTextInsideTheFilterPrompt(t *testing.T) {
	m := filterModel()
	m.notifier = notify.Notifier{Available: true, Enabled: true}

	m = press(m, "/", "n")
	if !m.notifier.Enabled {
		t.Error("typing n into the prompt muted notifications")
	}
	if m.deviceFilter.query != "n" {
		t.Errorf("query = %q, want %q", m.deviceFilter.query, "n")
	}
}
