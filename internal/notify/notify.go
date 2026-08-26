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
type Notifier struct {
	Enabled bool
}

// New enables notifications only when they were asked for and notify-send is
// actually installed.
func New(wanted bool) Notifier {
	if !wanted {
		return Notifier{}
	}
	_, err := exec.LookPath(command)
	return Notifier{Enabled: err == nil}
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
