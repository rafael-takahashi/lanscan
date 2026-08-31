package main

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/device"
	"github.com/rafael-takahashi/lanscan/internal/monitor"
)

func eventFor(kind monitor.EventKind, d device.Device) monitor.Event {
	return monitor.Event{Kind: kind, At: time.Date(2026, 8, 26, 19, 31, 4, 0, time.UTC), Device: d}
}

func samplePeer() device.Device {
	return device.Device{
		IP:  netip.MustParseAddr("192.168.18.5"),
		MAC: net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
	}
}

func TestFormatEventJoinAndLeave(t *testing.T) {
	line, summary := formatEvent(eventFor(monitor.EventJoin, samplePeer()))
	if !strings.Contains(line, "JOIN") || !strings.Contains(line, "192.168.18.5") {
		t.Errorf("join line = %q", line)
	}
	if summary != "Device connected" {
		t.Errorf("join summary = %q", summary)
	}

	line, summary = formatEvent(eventFor(monitor.EventLeave, samplePeer()))
	if !strings.Contains(line, "LEAVE") {
		t.Errorf("leave line = %q", line)
	}
	if summary != "Device disconnected" {
		t.Errorf("leave summary = %q", summary)
	}
}

// Info and error lines are for the log only; notifying on them would turn
// routine startup chatter into desktop popups.
func TestFormatEventDoesNotNotifyForInfoOrError(t *testing.T) {
	for _, kind := range []monitor.EventKind{monitor.EventInfo, monitor.EventError} {
		event := monitor.Event{Kind: kind, At: time.Now(), Text: "something happened"}
		line, summary := formatEvent(event)
		if summary != "" {
			t.Errorf("kind %v produced notification summary %q", kind, summary)
		}
		if !strings.Contains(line, "something happened") {
			t.Errorf("kind %v dropped its text: %q", kind, line)
		}
	}
}

func TestDescribeDeviceIncludesLabelWhenItAddsInformation(t *testing.T) {
	named := samplePeer()
	named.Hostname = "iphone"
	got := describeDevice(eventFor(monitor.EventJoin, named))

	if !strings.Contains(got, "192.168.18.5") || !strings.Contains(got, "02:11:22:33:44:55") {
		t.Errorf("describeDevice = %q, want IP and MAC", got)
	}
	if !strings.Contains(got, "iphone") {
		t.Errorf("describeDevice = %q, want the hostname", got)
	}
}

// When the only label is the IP itself, repeating it would read as
// "192.168.18.5 (192.168.18.5)".
func TestDescribeDeviceOmitsRedundantLabel(t *testing.T) {
	// A burned-in MAC we cannot attribute leaves nothing to say beyond the
	// IP. A randomized one would itself be a signal and earn a label.
	anonymous := samplePeer()
	anonymous.MAC = net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

	got := describeDevice(eventFor(monitor.EventJoin, anonymous))
	if strings.Contains(got, "(") {
		t.Errorf("describeDevice = %q, want no redundant parenthetical", got)
	}
}

func TestDescribeDeviceHandlesMissingMAC(t *testing.T) {
	noMAC := device.Device{IP: netip.MustParseAddr("192.168.18.5")}
	got := describeDevice(eventFor(monitor.EventJoin, noMAC))
	if !strings.Contains(got, "192.168.18.5") {
		t.Errorf("describeDevice = %q", got)
	}
}
