package probe

import (
	"net/netip"
	"testing"
)

func TestParseNmapXML(t *testing.T) {
	const out = `<?xml version="1.0"?><nmaprun>
<host>
 <hostnames><hostname name="desktop.lan" type="PTR"/></hostnames>
 <ports>
  <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Samba" version="4.19"/></port>
  <port protocol="tcp" portid="139"><state state="open"/><service name="netbios-ssn"/></port>
  <port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
  <port protocol="udp" portid="137"><state state="open"/><service name="netbios-ns"/></port>
 </ports>
 <os><osmatch name="Microsoft Windows 10" accuracy="97"/></os>
</host></nmaprun>`

	res, err := parseNmapXML([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if res.Hostname != "desktop.lan" {
		t.Errorf("Hostname = %q", res.Hostname)
	}
	if res.OS != "Microsoft Windows 10" {
		t.Errorf("OS = %q", res.OS)
	}
	// Only open TCP ports, sorted ascending.
	if len(res.OpenPorts) != 2 {
		t.Fatalf("OpenPorts = %+v, want 2 entries", res.OpenPorts)
	}
	if res.OpenPorts[0].Number != 139 || res.OpenPorts[1].Number != 445 {
		t.Errorf("ports not sorted ascending: %+v", res.OpenPorts)
	}
	if got := res.OpenPorts[1].Product; got != "Samba 4.19" {
		t.Errorf("Product = %q, want %q", got, "Samba 4.19")
	}
}

// nmap emits confident-looking OS matches for hosts it cannot really
// fingerprint. Both guards - accuracy and the presence of an open port -
// must reject those.
func TestParseNmapXMLRejectsUnreliableOS(t *testing.T) {
	noPorts := `<nmaprun><host><ports></ports>
	 <os><osmatch name="Netgear DG834G WAP" accuracy="96"/></os></host></nmaprun>`
	res, err := parseNmapXML([]byte(noPorts))
	if err != nil {
		t.Fatal(err)
	}
	if res.OS != "" {
		t.Errorf("OS guess accepted with no open ports: %q", res.OS)
	}

	lowAccuracy := `<nmaprun><host>
	 <ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports>
	 <os><osmatch name="Linux 2.6" accuracy="85"/></os></host></nmaprun>`
	res, err = parseNmapXML([]byte(lowAccuracy))
	if err != nil {
		t.Fatal(err)
	}
	if res.OS != "" {
		t.Errorf("low-accuracy OS guess accepted: %q", res.OS)
	}
}

func TestParseNmapXMLNoHosts(t *testing.T) {
	res, err := parseNmapXML([]byte(`<nmaprun></nmaprun>`))
	if err != nil {
		t.Fatal(err)
	}
	if res.OS != "" || len(res.OpenPorts) != 0 {
		t.Errorf("expected empty result, got %+v", res)
	}
}

func TestReverseARPA(t *testing.T) {
	got := reverseARPAName(netip.MustParseAddr("192.168.18.8"))
	if want := "8.18.168.192.in-addr.arpa."; got != want {
		t.Errorf("reverseARPAName = %q, want %q", got, want)
	}
}

func TestNBStatQuery(t *testing.T) {
	q := nbstatQuery()
	// 12-byte header + 1 length byte + 32 encoded bytes + root label + 4 bytes
	// of type and class.
	if len(q) != 50 {
		t.Fatalf("query is %d bytes, want 50", len(q))
	}
	if q[12] != 0x20 {
		t.Errorf("encoded label length = %#x, want 0x20", q[12])
	}
	// "*" is 0x2A, so its two nibbles encode to 'C' and 'K'; the 15 NUL pad
	// bytes all encode to "AA".
	if got := string(q[13:45]); got != "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Errorf("encoded name = %q", got)
	}
	if q[46] != 0x00 || q[47] != 0x21 {
		t.Errorf("query type = %#x%#x, want NBSTAT (0x0021)", q[46], q[47])
	}
}

func TestParseNBStat(t *testing.T) {
	build := func(names [][18]byte) []byte {
		b := make([]byte, nbstatNamesOffset+1)
		b[nbstatNamesOffset] = byte(len(names))
		for _, n := range names {
			b = append(b, n[:]...)
		}
		return b
	}
	entry := func(name string, suffix byte, flags uint16) [18]byte {
		var e [18]byte
		copy(e[:15], name+"               ")
		e[15] = suffix
		e[16], e[17] = byte(flags>>8), byte(flags)
		return e
	}

	// The group (workgroup) name must be skipped in favour of the
	// workstation name, regardless of ordering.
	pkt := build([][18]byte{
		entry("WORKGROUP", 0x00, 0x8000),
		entry("DESKTOP-7X2KP", 0x00, 0x0400),
	})
	if got := parseNBStat(pkt); got != "DESKTOP-7X2KP" {
		t.Errorf("parseNBStat = %q, want DESKTOP-7X2KP", got)
	}

	// A truncated packet must not panic or invent a name.
	if got := parseNBStat(pkt[:len(pkt)-4]); got != "" {
		t.Errorf("truncated packet yielded %q", got)
	}
	if got := parseNBStat(nil); got != "" {
		t.Errorf("empty packet yielded %q", got)
	}
}

func TestDeepScanOSDetectionRequiresPrivilege(t *testing.T) {
	if !(DeepScan{Sudo: true}).osDetectionPossible() {
		t.Error("sudo should enable OS detection")
	}
}
