// Package device holds the record we keep per LAN host and the heuristics
// used to describe it.
package device

import (
	"net"
	"net/netip"
	"strings"
	"time"
)

// Status is a device's presence on the network.
type Status int

const (
	Offline Status = iota
	Online
)

func (s Status) String() string {
	if s == Online {
		return "online"
	}
	return "offline"
}

// Connection is the inferred link type.
type Connection string

const (
	ConnUnknown  Connection = ""
	ConnEthernet Connection = "Ethernet"
	ConnWiFi     Connection = "Wi-Fi"
)

// Port is a service found by the deep scan.
type Port struct {
	Number  int
	Name    string
	Product string
}

// Device is everything we know about one host.
type Device struct {
	IP       netip.Addr
	MAC      net.HardwareAddr
	Vendor   string
	Hostname string

	Status    Status
	FirstSeen time.Time
	LastSeen  time.Time
	Misses    int // consecutive sweeps missed; drives offline debounce

	LatencyMS float64 // <0 when unknown
	TTL       int     // 0 when unknown

	OSGuess   string
	OpenPorts []Port

	IsSelf    bool
	IsGateway bool

	// DeepScanned is set once the one-shot nmap -sV -O has completed, so we
	// never pay its multi-minute cost for the same host twice.
	DeepScanned bool
	DeepRunning bool
}

// Key identifies a device across scans. MAC is the stable identity where we
// have one; phones cycling randomized MACs will legitimately appear as new
// devices, which is the honest reading of what the network shows us.
func (d *Device) Key() string {
	if len(d.MAC) == 6 {
		return d.MAC.String()
	}
	return d.IP.String()
}

// RandomizedMAC reports whether the address is locally administered, i.e. the
// device generated it for privacy rather than burning in a vendor OUI. This is
// standard modern iOS/Android behaviour and is why vendor lookup comes back
// empty for phones.
func (d *Device) RandomizedMAC() bool {
	return len(d.MAC) == 6 && d.MAC[0]&0x02 != 0
}

// VendorLabel is the vendor name, or an explanation of why there isn't one.
func (d *Device) VendorLabel() string {
	switch {
	case d.Vendor != "":
		return d.Vendor
	case d.RandomizedMAC():
		return "(randomized MAC)"
	case len(d.MAC) != 6:
		return "-"
	default:
		return "(unknown)"
	}
}

// Latency thresholds for the link-type heuristic. Wired paths on a LAN answer
// in well under a millisecond; Wi-Fi consistently lands in the tens of ms.
const (
	ethernetMaxMS = 3.0
	wifiMinMS     = 8.0
)

// Connection infers the link type from round-trip latency. It deliberately
// returns ConnUnknown in the gap between the thresholds rather than guessing.
func (d *Device) Connection() Connection {
	switch {
	case d.IsSelf:
		return ConnUnknown
	case d.LatencyMS < 0:
		return ConnUnknown
	case d.LatencyMS <= ethernetMaxMS:
		return ConnEthernet
	case d.LatencyMS >= wifiMinMS:
		return ConnWiFi
	default:
		return ConnUnknown
	}
}

// OSFamily guesses the OS. A deep-scan result wins; otherwise we fall back to
// the initial TTL, which distinguishes Windows from the Unix family but no
// more than that.
func (d *Device) OSFamily() string {
	if d.OSGuess != "" {
		return d.OSGuess
	}
	switch {
	case d.TTL == 0:
		return ""
	case d.TTL > 128:
		return "network gear?"
	case d.TTL > 64:
		return "Windows?"
	default:
		return "Linux/Unix?"
	}
}

// Type describes what the device probably is, combining every weak signal we
// have. Each signal alone is unreliable; the combination is usually right.
func (d *Device) Type() string {
	for _, infer := range []func() string{
		d.roleOnNetwork, d.typeFromPorts, d.typeFromSilence, d.typeFromWeakSignals,
	} {
		if kind := infer(); kind != "" {
			return kind
		}
	}
	return ""
}

func (d *Device) roleOnNetwork() string {
	switch {
	case d.IsGateway:
		return "Router / gateway"
	case d.IsSelf:
		return "This machine"
	default:
		return ""
	}
}

// typeFromSilence reads an absence of services. Having actually looked and
// found nothing open is strong evidence of a phone or tablet, which ship
// locked down; not having looked yet says nothing.
func (d *Device) typeFromSilence() string {
	if !d.DeepScanned || len(d.OpenPorts) > 0 {
		return ""
	}
	switch {
	case d.RandomizedMAC():
		return "Phone / tablet"
	case d.Connection() == ConnWiFi:
		return "Wi-Fi client (no services)"
	default:
		return "Client (no services)"
	}
}

func (d *Device) typeFromWeakSignals() string {
	if d.RandomizedMAC() && d.Connection() == ConnWiFi {
		return "Phone / tablet?"
	}
	if family := d.OSFamily(); family != "" {
		return strings.TrimSuffix(family, "?") + " host?"
	}
	return ""
}

// portSignatures maps a distinctive open port to what it implies. Order
// matters: the first match wins, so specific services precede generic ones.
var portSignatures = []struct {
	port int
	kind string
}{
	{62078, "iPhone / iPad"},
	{9100, "Printer"},
	{631, "Printer"},
	{515, "Printer"},
	{8009, "Chromecast / Android TV"},
	{7000, "Apple device"},
	{5000, "Apple device"},
	{445, "PC (Windows file sharing)"},
	{139, "PC (Windows file sharing)"},
	{135, "PC (Windows)"},
	{5357, "PC (Windows)"},
	{3389, "PC (Windows RDP)"},
	{548, "Mac / NAS (AFP)"},
	{22, "Linux/Unix host (SSH)"},
	{53, "DNS server"},
}

func (d *Device) typeFromPorts() string {
	open := make(map[int]bool, len(d.OpenPorts))
	for _, port := range d.OpenPorts {
		open[port.Number] = true
	}
	for _, signature := range portSignatures {
		if open[signature.port] {
			return signature.kind
		}
	}
	return ""
}

// Label is the friendliest name we have for the device, for notifications and
// the event log.
func (d *Device) Label() string {
	if d.Hostname != "" {
		return d.Hostname
	}
	if v := d.Vendor; v != "" {
		return v
	}
	if t := d.Type(); t != "" {
		return t
	}
	return d.IP.String()
}
