// Package notify sends desktop notifications via notify-send.
package notify

import (
	"context"
	"os/exec"
	"time"
)

const (
	command     = "notify-send"
	appName     = "lanscan"
	sendTimeout = 5 * time.Second
)

// Notifier posts desktop notifications. A zero Notifier is disabled, so a
// missing notify-send degrades to silence rather than an error path.
//
// Availability and intent are tracked apart because they fail differently: a
// missing notify-send is a fact about the machine that no keypress can change,
// while being switched off is a choice the user can take back.
type Notifier struct {
	Available bool
	Enabled   bool
}

// New enables notifications only when they were asked for and notify-send is
// actually installed.
func New(wanted bool) Notifier {
	_, err := exec.LookPath(command)
	available := err == nil
	return Notifier{Available: available, Enabled: wanted && available}
}

// SetEnabled switches notifications on or off and reports what actually took
// effect, which is never "on" without notify-send to send them.
func (n *Notifier) SetEnabled(on bool) bool {
	n.Enabled = on && n.Available
	return n.Enabled
}

// Send posts a notification without blocking the caller and ignores failures:
// a missing notification must never disrupt monitoring.
func (n Notifier) Send(summary, body string) {
	if !n.Enabled {
		return
	}
	go runNotifySend(sendArgs(summary, body))
}

func sendArgs(summary, body string) []string {
	return []string{"-a", appName, summary, body}
}

func runNotifySend(args []string) {
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	_ = exec.CommandContext(ctx, command, args...).Run()
}
