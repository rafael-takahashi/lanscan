package monitor

import (
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
)

type EventKind int

const (
	EventJoin EventKind = iota
	EventLeave
	EventInfo
	EventError
)

// Event is one line in the log pane, and the trigger for a notification.
type Event struct {
	Kind   EventKind
	At     time.Time
	Device device.Device // zero-valued for EventInfo and EventError
	Text   string
}
