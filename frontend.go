package main

import (
	"context"
	"errors"
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/rafael-takahashi/lanscan/internal/monitor"
	"github.com/rafael-takahashi/lanscan/internal/netif"
	"github.com/rafael-takahashi/lanscan/internal/notify"
	"github.com/rafael-takahashi/lanscan/internal/probe"
	"github.com/rafael-takahashi/lanscan/internal/ui"
)

func runTUI(ctx context.Context, mon *monitor.Monitor, ifi *netif.Iface, notifier notify.Notifier) error {
	program := tea.NewProgram(ui.New(ctx, mon, ifi, notifier), tea.WithAltScreen(), tea.WithContext(ctx))
	_, err := program.Run()
	if errors.Is(err, tea.ErrProgramKilled) || errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// runHeadless drops the terminal UI for a line per event on stdout, so the
// monitor can be piped, logged or supervised, with the same notifications.
func runHeadless(ctx context.Context, mon *monitor.Monitor, ifi *netif.Iface,
	notifier notify.Notifier, cfg monitor.Config) error {
	fmt.Println(headlessBanner(ifi, cfg))
	for {
		select {
		case <-ctx.Done():
			return nil
		case event, open := <-mon.Events():
			if !open {
				return nil
			}
			reportEvent(event, notifier)
		}
	}
}

func headlessBanner(ifi *netif.Iface, cfg monitor.Config) string {
	deepScan := "on"
	if !cfg.DeepScanEnabled || !probe.NmapAvailable() {
		deepScan = "off"
	}
	return fmt.Sprintf("lanscan %s · %s on %s · sweep %s · offline after %d misses · deep scan %s",
		version, ifi.Prefix, ifi.Name, cfg.SweepInterval, cfg.MissThreshold, deepScan)
}

func reportEvent(event monitor.Event, notifier notify.Notifier) {
	line, summary := formatEvent(event)
	fmt.Println(line)
	if summary != "" {
		notifier.Send(summary, describeDevice(event))
	}
}

func formatEvent(event monitor.Event) (line, notifySummary string) {
	stamp := event.At.Format("2006-01-02 15:04:05")
	switch event.Kind {
	case monitor.EventJoin:
		return fmt.Sprintf("%s  JOIN   %s", stamp, describeDevice(event)), "Device connected"
	case monitor.EventLeave:
		return fmt.Sprintf("%s  LEAVE  %s", stamp, describeDevice(event)), "Device disconnected"
	case monitor.EventError:
		return fmt.Sprintf("%s  ERROR  %s", stamp, event.Text), ""
	default:
		return fmt.Sprintf("%s  INFO   %s", stamp, event.Text), ""
	}
}

func describeDevice(event monitor.Event) string {
	seen := event.Device
	described := seen.IP.String()
	if len(seen.MAC) == 6 {
		described += " " + seen.MAC.String()
	}
	if label := seen.Label(); label != "" && label != seen.IP.String() {
		described += " (" + label + ")"
	}
	return described
}
