package notify

import (
	"os/exec"
	"strings"
	"testing"
)

// A disabled Notifier must be safe to call: the rest of the program treats
// notification as fire-and-forget and never checks a return value.
func TestDisabledNotifierIsSilentAndSafe(t *testing.T) {
	var zero Notifier
	if zero.Enabled {
		t.Error("the zero Notifier should be disabled")
	}
	zero.Send("summary", "body") // must not panic or block

	if got := New(false); got.Enabled {
		t.Error("New(false) should never enable notifications")
	}
}

// Whether New(true) enables depends on the machine, so assert the rule rather
// than a fixed answer.
func TestNewFollowsCommandAvailability(t *testing.T) {
	_, lookupErr := exec.LookPath(command)
	installed := lookupErr == nil
	if got := New(true).Enabled; got != installed {
		t.Errorf("New(true).Enabled = %v, but %s installed = %v", got, command, installed)
	}
}

// SetEnabled is the runtime toggle behind the dashboard's "n" key. It may
// never enable notifications on a machine that cannot send them.
func TestSetEnabledRespectsAvailability(t *testing.T) {
	present := Notifier{Available: true}
	if !present.SetEnabled(true) || !present.Enabled {
		t.Error("SetEnabled(true) did not enable an available notifier")
	}
	if present.SetEnabled(false) || present.Enabled {
		t.Error("SetEnabled(false) did not disable")
	}

	missing := Notifier{Available: false}
	if missing.SetEnabled(true) || missing.Enabled {
		t.Error("notifications were enabled without notify-send")
	}
}

// -no-notify starts the tool silent, but the machine's capability is a
// separate fact: the dashboard needs it to know the key is worth offering.
func TestNewRecordsAvailabilityEvenWhenUnwanted(t *testing.T) {
	_, lookupErr := exec.LookPath(command)
	installed := lookupErr == nil

	got := New(false)
	if got.Enabled {
		t.Error("New(false) should never enable notifications")
	}
	if got.Available != installed {
		t.Errorf("New(false).Available = %v, but %s installed = %v", got.Available, command, installed)
	}
}

func TestSendArgs(t *testing.T) {
	args := sendArgs("Device connected", "192.168.18.5")

	if len(args) != 4 {
		t.Fatalf("args = %v, want 4 elements", args)
	}
	if args[0] != "-a" || args[1] != appName {
		t.Errorf("notification not attributed to %s: %v", appName, args)
	}
	if args[2] != "Device connected" || args[3] != "192.168.18.5" {
		t.Errorf("summary/body misplaced: %v", args)
	}
}

// Bodies carry device labels that may contain newlines and dashes; they must
// be passed as a single argument rather than split.
func TestSendArgsKeepsMultilineBodyIntact(t *testing.T) {
	body := "192.168.18.5 — iPhone\n02:11:22:33:44:55"
	args := sendArgs("Device connected", body)

	if len(args) != 4 {
		t.Fatalf("a multiline body was split across arguments: %v", args)
	}
	if !strings.Contains(args[3], "\n") {
		t.Error("newline lost from the notification body")
	}
}
