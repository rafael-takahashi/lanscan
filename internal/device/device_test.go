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

func TestConnectionHeuristic(t *testing.T) {
	cases := []struct {
		name string
		d    Device
		want Connection
	}{
		{"wired sub-millisecond", Device{LatencyMS: 0.3}, ConnEthernet},
		{"wifi typical", Device{LatencyMS: 15.2}, ConnWiFi},
		{"ambiguous middle", Device{LatencyMS: 5}, ConnUnknown},
		{"unmeasured", Device{LatencyMS: -1}, ConnUnknown},
		{"self is not classified", Device{LatencyMS: 0.1, IsSelf: true}, ConnUnknown},
	}
	for _, c := range cases {
		if got := c.d.Connection(); got != c.want {
			t.Errorf("%s: Connection = %q, want %q", c.name, got, c.want)
		}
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
