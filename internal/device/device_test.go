package device

import (
	"net"
	"net/netip"
	"testing"
)

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRandomizedMAC(t *testing.T) {
	// The locally-administered bit is the second-least-significant bit of the
	// first byte; phones set it, real vendor OUIs don't.
	cases := map[string]bool{
		"00:0c:29:11:22:33": false, // VMware
		"3c:7c:3f:00:00:01": false, // real vendor
		"02:11:22:33:44:55": true,
		"6a:1b:2c:3d:4e:5f": true,
		"be:ef:00:00:00:01": true,
	}
	for addr, want := range cases {
		d := Device{MAC: mustMAC(t, addr)}
		if got := d.RandomizedMAC(); got != want {
			t.Errorf("%s: RandomizedMAC = %v, want %v", addr, got, want)
		}
	}
}

func TestVendorLabel(t *testing.T) {
	randomized := Device{MAC: mustMAC(t, "02:11:22:33:44:55")}
	if got := randomized.VendorLabel(); got != "randomized" {
		t.Errorf("randomized: got %q", got)
	}
	known := Device{MAC: mustMAC(t, "00:0c:29:11:22:33"), Vendor: "VMware"}
	if got := known.VendorLabel(); got != "VMware" {
		t.Errorf("known vendor: got %q", got)
	}
	// The table form must be the shortened one; the column is too narrow for
	// the registry's legal-entity names.
	verbose := Device{MAC: mustMAC(t, "00:0c:29:11:22:33"), Vendor: "Huawei Technologies Co.,Ltd"}
	if got := verbose.VendorLabel(); got != "Huawei" {
		t.Errorf("VendorLabel = %q, want the shortened name", got)
	}
	if got := verbose.VendorDetail(); got != "Huawei Technologies Co.,Ltd" {
		t.Errorf("VendorDetail = %q, want the full registry name", got)
	}
	noMAC := Device{}
	if got := noMAC.VendorLabel(); got != "-" {
		t.Errorf("no MAC: got %q", got)
	}
}

// withLatency builds a device carrying the given round-trip samples. The MAC
// is burned-in so the randomized-MAC rule doesn't pre-empt the measurement.
func withLatency(samples ...float64) Device {
	d := Device{MAC: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, LatencyMS: -1}
	for _, sample := range samples {
		d.RecordLatency(sample)
		d.LatencyMS = sample
	}
	return d
}

func randomizedMAC() net.HardwareAddr {
	return net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
}

func TestConnectionHeuristic(t *testing.T) {
	wirelessObserver := withLatency(0.2, 0.3, 0.25, 0.4)
	wirelessObserver.LocalWireless = true

	self := withLatency(0.1, 0.1, 0.1)
	self.IsSelf = true

	phone := withLatency(2.49, 2.5, 2.6)
	phone.MAC = randomizedMAC()

	cases := []struct {
		name string
		d    Device
		want Connection
	}{
		{"wired: sub-millisecond and steady", withLatency(0.19, 0.3, 0.25, 0.4), ConnEthernet},
		{"wi-fi: slow floor", withLatency(12.1, 14.4), ConnWiFi},
		{"unmeasured", withLatency(), ConnUnknown},
		{"between the floors", withLatency(2.0, 2.1, 2.2), ConnUnknown},
		{"self is not classified", self, ConnUnknown},
		{"a randomized MAC is a Wi-Fi client whatever the latency", phone, ConnWiFi},
		{"a wireless observer cannot tell the links apart", wirelessObserver, ConnUnknown},
	}
	for _, c := range cases {
		if got := c.d.Connection(); got != c.want {
			t.Errorf("%s: Connection = %q, want %q", c.name, got, c.want)
		}
	}
}

// The regression this heuristic exists for: a Wi-Fi station that has just
// transmitted answers as fast as a wired host, so a single quick sample - or
// several, if they all catch it awake - must never be read as Ethernet. What
// gives it away is the spread once it has to wait for a beacon.
func TestConnectionRejectsWiredClaimOnJitter(t *testing.T) {
	jittery := withLatency(0.4, 0.5, 3.6)
	if got := jittery.Connection(); got != ConnWiFi {
		t.Errorf("Connection = %q, want %q: a 3.2ms spread is not a wired link", got, ConnWiFi)
	}

	// One fast sample is exactly what the old single-sample heuristic fell
	// for; it is not enough to claim a wire.
	single, pair := withLatency(0.19), withLatency(0.19, 0.2)
	if got := single.Connection(); got != ConnUnknown {
		t.Errorf("Connection = %q on a single sample, want %q", got, ConnUnknown)
	}
	if got := pair.Connection(); got != ConnUnknown {
		t.Errorf("Connection = %q on two samples, want %q", got, ConnUnknown)
	}
}

func TestLatencyRingKeepsTheMostRecentSamples(t *testing.T) {
	// A slow Wi-Fi past, then enough fast samples to push every slow one out.
	d := withLatency(50, 60, 70, 80, 0.2, 0.3, 0.25, 0.4, 0.35, 0.3, 0.2, 0.4)

	floor, spread, samples := d.latency.profile()
	if samples != latencyHistory {
		t.Errorf("samples = %d, want %d", samples, latencyHistory)
	}
	if floor > 1 || spread > 1 {
		t.Errorf("floor = %.2f, spread = %.2f: stale slow samples were not evicted", floor, spread)
	}
	if got := d.Connection(); got != ConnEthernet {
		t.Errorf("Connection = %q, want %q once the ring holds only fast samples", got, ConnEthernet)
	}
}

// A failed probe is not a measurement; recording it as one would poison the
// floor and the spread alike.
func TestRecordLatencyIgnoresFailedProbes(t *testing.T) {
	d := withLatency(0.2, 0.3, 0.25)
	d.RecordLatency(-1)

	if _, _, samples := d.latency.profile(); samples != 3 {
		t.Errorf("samples = %d, want 3: a failed probe was recorded", samples)
	}
}

// A device that returns may be on a different link, so its history must not
// outlive the disconnection.
func TestForgetLatencyClearsTheHistory(t *testing.T) {
	d := withLatency(0.2, 0.3, 0.25)
	d.ForgetLatency()

	if _, _, samples := d.latency.profile(); samples != 0 {
		t.Errorf("samples = %d after ForgetLatency, want 0", samples)
	}
	if d.LatencyMS >= 0 {
		t.Errorf("LatencyMS = %v after ForgetLatency, want a negative unknown", d.LatencyMS)
	}
	if got := d.Connection(); got != ConnUnknown {
		t.Errorf("Connection = %q after ForgetLatency, want %q", got, ConnUnknown)
	}
}

func TestOSFamilyFromTTL(t *testing.T) {
	cases := map[int]string{0: "", 64: "Linux/Unix?", 128: "Windows?", 255: "network gear?"}
	for ttl, want := range cases {
		if got := (&Device{TTL: ttl}).OSFamily(); got != want {
			t.Errorf("TTL %d: got %q, want %q", ttl, got, want)
		}
	}
	// A real fingerprint always beats the TTL guess.
	d := Device{TTL: 128, OSGuess: "Microsoft Windows 11"}
	if got := d.OSFamily(); got != "Microsoft Windows 11" {
		t.Errorf("deep scan result ignored: got %q", got)
	}
}

func TestType(t *testing.T) {
	cases := []struct {
		name string
		d    Device
		want string
	}{
		{"gateway wins over everything", Device{IsGateway: true, OpenPorts: []Port{{Number: 53}}}, "Router"},
		{"self", Device{IsSelf: true}, "This machine"},
		{"windows via smb", Device{OpenPorts: []Port{{Number: 445}}}, "Windows PC"},
		{"printer", Device{OpenPorts: []Port{{Number: 9100}}}, "Printer"},
		{"iphone port beats ssh", Device{OpenPorts: []Port{{Number: 22}, {Number: 62078}}}, "iPhone/iPad"},
		{
			"scanned, no ports, randomized MAC reads as a phone",
			Device{DeepScanned: true, MAC: mustMAC(t, "02:11:22:33:44:55")},
			"Phone/tablet",
		},
		{
			"unscanned randomized MAC on wifi is only a guess",
			Device{MAC: mustMAC(t, "02:11:22:33:44:55"), LatencyMS: 15},
			"Phone/tablet?",
		},
		{"nothing known", Device{LatencyMS: -1}, ""},
	}
	for _, c := range cases {
		if got := c.d.Type(); got != c.want {
			t.Errorf("%s: Type = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestKeyPrefersMAC(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.5")
	withMAC := Device{IP: ip, MAC: mustMAC(t, "00:0c:29:11:22:33")}
	if got := withMAC.Key(); got != "00:0c:29:11:22:33" {
		t.Errorf("Key = %q, want the MAC", got)
	}
	// Without a MAC there is nothing more stable than the address.
	if got := (&Device{IP: ip}).Key(); got != "192.168.1.5" {
		t.Errorf("Key = %q, want the IP", got)
	}
}

func TestLabelFallbackChain(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.5")
	if got := (&Device{IP: ip, Hostname: "nas"}).Label(); got != "nas" {
		t.Errorf("hostname should win, got %q", got)
	}
	if got := (&Device{IP: ip, Vendor: "Intel Corporate"}).Label(); got != "Intel" {
		t.Errorf("vendor should be next, and shortened, got %q", got)
	}
	if got := (&Device{IP: ip, LatencyMS: -1}).Label(); got != "192.168.1.5" {
		t.Errorf("IP is the last resort, got %q", got)
	}
}

// A Windows host with its firewall dropping ICMP gives us no TTL at all, and
// is exactly the host that answers NetBIOS. That pairing is the whole reason
// the name source is worth keeping.
func TestOSFamilyFallsBackToTheNameSource(t *testing.T) {
	cases := map[NameSource]string{
		NameSourceNetBIOS:    "Windows?",
		NameSourceMDNS:       "",
		NameSourceReverseDNS: "",
		NameSourceNone:       "",
	}
	for source, want := range cases {
		d := Device{NameSource: source}
		if got := d.OSFamily(); got != want {
			t.Errorf("source %q: got %q, want %q", source, got, want)
		}
	}
}

// Samba answers NetBIOS on Linux, so the hop limit - direct evidence of the IP
// stack - has to outrank the name protocol whenever we have one.
func TestOSFamilyPrefersTTLOverTheNameSource(t *testing.T) {
	d := Device{TTL: 64, NameSource: NameSourceNetBIOS}
	if got := d.OSFamily(); got != "Linux/Unix?" {
		t.Errorf("OSFamily = %q, want the TTL reading", got)
	}
}
