// Package device holds the record we keep per LAN host and the heuristics
// used to describe it.
package device

import (
	"net"
	"net/netip"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/oui"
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

// NameSource records which protocol answered the hostname query. It is a
// signal in its own right, independent of the name it carried: only a Windows
// networking stack answers NetBIOS, and reverse DNS resolving means the
// router's DHCP table knew the name even though the host itself stayed quiet.
type NameSource string

const (
	NameSourceNone       NameSource = ""
	NameSourceMDNS       NameSource = "mDNS"
	NameSourceNetBIOS    NameSource = "NetBIOS"
	NameSourceReverseDNS NameSource = "reverse DNS"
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
	// NameSource is the protocol that supplied Hostname, kept because which
	// one answered says something the name itself does not.
	NameSource NameSource

	Status    Status
	FirstSeen time.Time
	LastSeen  time.Time
	Misses    int // consecutive sweeps missed; drives offline debounce

	LatencyMS float64 // most recent sample; <0 when unknown
	TTL       int     // 0 when unknown
	// latency holds recent samples because a single round trip cannot tell
	// the link types apart: an awake Wi-Fi station answers as fast as a wired
	// host, and only betrays itself across several measurements.
	latency latencyRing

	// LocalWireless records that we observe from a wireless interface, which
	// puts our own radio's jitter into every measurement we take.
	LocalWireless bool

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

// randomizedVendorLabel explains an absent vendor rather than leaving the
// column blank: a locally administered MAC is a deliberate privacy feature,
// not a lookup failure.
const randomizedVendorLabel = "randomized"

// VendorLabel is the table form: the manufacturer with registry boilerplate
// stripped, or an explanation of why there isn't one.
func (d *Device) VendorLabel() string {
	switch {
	case d.Vendor != "":
		return oui.Shorten(d.Vendor)
	case d.RandomizedMAC():
		return randomizedVendorLabel
	case len(d.MAC) != 6:
		return "-"
	default:
		return "(unknown)"
	}
}

// VendorDetail is the full registry name, for the detail pane where there is
// room to show what the table had to abbreviate.
func (d *Device) VendorDetail() string {
	if d.Vendor != "" {
		return d.Vendor
	}
	return d.VendorLabel()
}

// latencyHistory is how many recent samples the link heuristic reasons over.
// Small enough to follow a device that switches links, large enough that one
// quiet moment on Wi-Fi cannot pass for a wired floor.
const latencyHistory = 8

// latencyRing keeps the most recent round-trip times for one device. It is a
// fixed array so a Device stays copyable by value, which the event and
// snapshot paths rely on.
type latencyRing struct {
	samples [latencyHistory]float64
	next    int
	count   int
}

func (r *latencyRing) add(ms float64) {
	r.samples[r.next] = ms
	r.next = (r.next + 1) % latencyHistory
	if r.count < latencyHistory {
		r.count++
	}
}

// profile reports the floor and the spread of the recorded samples. The floor
// is the best the path ever managed, which is the closest thing we have to the
// link's true cost; the spread is what separates the two link types.
func (r *latencyRing) profile() (floor, spread float64, samples int) {
	if r.count == 0 {
		return 0, 0, 0
	}
	floor, ceiling := r.samples[0], r.samples[0]
	for _, sample := range r.samples[:r.count] {
		floor = min(floor, sample)
		ceiling = max(ceiling, sample)
	}
	return floor, ceiling - floor, r.count
}

// RecordLatency files a successful measurement. Failed probes are not samples:
// a timeout says nothing about the link's speed.
func (d *Device) RecordLatency(ms float64) {
	if ms < 0 {
		return
	}
	d.latency.add(ms)
}

// ForgetLatency drops the history when a device goes offline, so a phone that
// returns on a different link is not judged on how it behaved on the old one.
func (d *Device) ForgetLatency() {
	d.latency = latencyRing{}
	d.LatencyMS = -1
}

// Thresholds for the link-type heuristic, in milliseconds. Wired paths on a
// LAN answer in a fraction of a millisecond and barely vary; Wi-Fi scatters,
// because a station that has to wait for the next beacon to wake answers many
// times slower than the same station moments earlier.
const (
	ethernetFloorMS  = 1.0
	ethernetSpreadMS = 1.0
	wifiFloorMS      = 3.0
	wifiSpreadMS     = 2.0
)

// minEthernetSamples is how many measurements a wired claim needs. One lucky
// sample from an awake Wi-Fi station is indistinguishable from a wired host,
// so a single reading may never assert Ethernet.
const minEthernetSamples = 3

// Connection infers the link type. Latency is only part of it: two structural
// signals outrank any measurement, and where neither applies the heuristic
// prefers ConnUnknown over a guess.
func (d *Device) Connection() Connection {
	switch {
	case d.IsSelf:
		return ConnUnknown
	// MAC randomization is an 802.11 privacy feature - wired NICs do not do
	// it - so the address itself settles the question.
	case d.RandomizedMAC():
		return ConnWiFi
	// Our own radio's jitter lands in every measurement we take, which leaves
	// nothing in the numbers to tell the two links apart.
	case d.LocalWireless:
		return ConnUnknown
	}
	return d.connectionFromLatency()
}

func (d *Device) connectionFromLatency() Connection {
	floor, spread, samples := d.latency.profile()
	switch {
	case samples == 0:
		return ConnUnknown
	case floor >= wifiFloorMS || spread >= wifiSpreadMS:
		return ConnWiFi
	case samples >= minEthernetSamples && floor <= ethernetFloorMS && spread <= ethernetSpreadMS:
		return ConnEthernet
	default:
		return ConnUnknown
	}
}

// OSFamily guesses the OS from the strongest signal available: a deep-scan
// fingerprint, else the initial TTL, else which protocol knew the hostname.
func (d *Device) OSFamily() string {
	if d.OSGuess != "" {
		return d.OSGuess
	}
	if family := osFromTTL(d.TTL); family != "" {
		return family
	}
	return osFromNameSource(d.NameSource)
}

// osFromTTL reads the initial hop limit, which distinguishes Windows from the
// Unix family but no more than that.
func osFromTTL(ttl int) string {
	switch {
	case ttl == 0:
		return ""
	case ttl > 128:
		return "network gear?"
	case ttl > 64:
		return "Windows?"
	default:
		return "Linux/Unix?"
	}
}

// osFromNameSource is the last resort, and it only ever fires for hosts that
// gave us no TTL - which is largely Windows, since its firewall drops ICMP
// echo by default while still answering NetBIOS. It is ranked below the TTL
// because Samba makes Linux answer NetBIOS too, and the hop limit is direct
// evidence of the IP stack where the name protocol is only a convention.
//
// mDNS is deliberately not the mirror of this: it spans Apple, Linux and
// Android, which is not an OS family worth naming.
func osFromNameSource(source NameSource) string {
	if source == NameSourceNetBIOS {
		return "Windows?"
	}
	return ""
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
		return "Router"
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
		return "Phone/tablet"
	case d.Connection() == ConnWiFi:
		return "Wi-Fi client"
	default:
		return "Client"
	}
}

func (d *Device) typeFromWeakSignals() string {
	// A randomized MAC is already a Wi-Fi client by construction; what stays
	// uncertain is only whether it is a phone rather than a laptop.
	if d.RandomizedMAC() {
		return "Phone/tablet?"
	}
	// The OS family already carries its own uncertainty marker, and the TYPE
	// column is too narrow to spend six cells on the word "host".
	return d.OSFamily()
}

// portSignatures maps a distinctive open port to what it implies. Order
// matters: the first match wins, so specific services precede generic ones.
var portSignatures = []struct {
	port int
	kind string
}{
	{62078, "iPhone/iPad"},
	{9100, "Printer"},
	{631, "Printer"},
	{515, "Printer"},
	{8009, "Chromecast"},
	{7000, "Apple"},
	{5000, "Apple"},
	{445, "Windows PC"},
	{139, "Windows PC"},
	{135, "Windows PC"},
	{5357, "Windows PC"},
	{3389, "Windows PC"},
	{548, "Mac / NAS"},
	{22, "Linux (SSH)"},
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
	if d.Vendor != "" {
		return oui.Shorten(d.Vendor)
	}
	if t := d.Type(); t != "" {
		return t
	}
	return d.IP.String()
}
