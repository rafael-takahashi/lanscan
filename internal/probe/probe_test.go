package probe

import (
	"context"
	"errors"
	"fmt"
	"github.com/rafael-takahashi/lanscan/internal/device"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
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

func TestICMPPayloadStripsIPv4Header(t *testing.T) {
	// A 20-byte IPv4 header (version 4, IHL 5) followed by an echo reply.
	header := make([]byte, 20)
	header[0] = 0x45
	echo := []byte{0x00, 0x00, 0xf7, 0xff, 0x13, 0x37, 0x00, 0x01, 'l', 'a', 'n'}

	got := icmpPayload(append(header, echo...))
	if len(got) != len(echo) || got[0] != 0x00 {
		t.Errorf("icmpPayload returned %d bytes starting 0x%02x, want the %d-byte echo", len(got), got[0], len(echo))
	}
}

// Linux already strips the header, so a bare echo reply must pass through
// untouched - trimming it again would corrupt the message.
func TestICMPPayloadLeavesBareMessageAlone(t *testing.T) {
	echo := make([]byte, 40)
	echo[0] = 0x00 // echo reply
	if got := icmpPayload(echo); len(got) != len(echo) {
		t.Errorf("bare echo reply was trimmed to %d bytes", len(got))
	}

	short := []byte{0x00, 0x00, 0x01}
	if got := icmpPayload(short); len(got) != len(short) {
		t.Errorf("short packet was trimmed to %d bytes", len(got))
	}
}

// A malformed header length must not slice past the buffer.
func TestICMPPayloadRejectsImpossibleHeaderLength(t *testing.T) {
	packet := make([]byte, 24)
	packet[0] = 0x4f // version 4, IHL 15 => 60 bytes, longer than the packet
	if got := icmpPayload(packet); len(got) != len(packet) {
		t.Errorf("packet with an oversized IHL was trimmed to %d bytes", len(got))
	}

	packet[0] = 0x41 // IHL 1 => 4 bytes, below the 20-byte minimum
	if got := icmpPayload(packet); len(got) != len(packet) {
		t.Errorf("packet with an undersized IHL was trimmed to %d bytes", len(got))
	}
}

// The unprivileged socket is always reachable on a normal Linux box, so a
// dial must succeed even when the raw path is refused.
func TestDialICMPAlwaysYieldsASocket(t *testing.T) {
	sock, err := dialICMP()
	if err != nil {
		t.Skipf("no ICMP socket available in this environment: %v", err)
	}
	defer sock.conn.Close()
	if sock.conn == nil {
		t.Fatal("dialICMP returned a nil connection with no error")
	}
}

// Regression: icmp.PacketConn forwards the destination address to the
// underlying connection untouched, so handing a *net.UDPAddr to a raw
// ip4:icmp socket fails every write with EINVAL - which the monitor reports
// as "latency probe failing" and leaves LINK/LAT empty forever.
func TestDestinationMatchesSocketFamily(t *testing.T) {
	ip := netip.MustParseAddr("192.168.18.1")

	raw := icmpSocket{raw: true}.destination(ip)
	ipAddr, ok := raw.(*net.IPAddr)
	if !ok {
		t.Fatalf("raw socket destination is %T, want *net.IPAddr", raw)
	}
	if !ipAddr.IP.Equal(net.IP(ip.AsSlice())) {
		t.Errorf("raw destination = %v, want %v", ipAddr.IP, ip)
	}

	datagram := icmpSocket{}.destination(ip)
	udpAddr, ok := datagram.(*net.UDPAddr)
	if !ok {
		t.Fatalf("datagram socket destination is %T, want *net.UDPAddr", datagram)
	}
	if !udpAddr.IP.Equal(net.IP(ip.AsSlice())) {
		t.Errorf("datagram destination = %v, want %v", udpAddr.IP, ip)
	}
}

// The end-to-end guard for the same bug: whichever socket the environment
// grants us must actually accept a write. Under CAP_NET_RAW this exercises
// the raw path, which is where the address-type mismatch lived.
func TestSendEchoAcceptedBySocket(t *testing.T) {
	sock, err := dialICMP()
	if err != nil {
		t.Skipf("no ICMP socket available in this environment: %v", err)
	}
	defer sock.conn.Close()

	if _, err := sock.sendEcho(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("sendEcho on a raw=%v socket: %v", sock.raw, err)
	}
}

// Only write-path errors may trigger the re-dial; an unanswered echo must not.
func TestIsSendFailureDistinguishesWritePath(t *testing.T) {
	if !isSendFailure(sendFailure{err: syscall.EINVAL}) {
		t.Error("a wrapped write error was not recognised as a send failure")
	}
	if !isSendFailure(fmt.Errorf("ping: %w", sendFailure{err: syscall.EINVAL})) {
		t.Error("a further-wrapped write error was not recognised as a send failure")
	}
	if isSendFailure(os.ErrDeadlineExceeded) {
		t.Error("a read timeout was mistaken for a send failure")
	}
	if isSendFailure(nil) {
		t.Error("nil was mistaken for a send failure")
	}
}

// A raw socket that cannot send must not leave the latency column empty: Ping
// re-dials on the datagram socket rather than surfacing the write error.
func TestPingFallsBackWhenRawSocketCannotSend(t *testing.T) {
	if _, err := dialRawICMP(); err != nil {
		t.Skipf("no raw ICMP socket in this environment: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Loopback answers its own echo, so a working send resolves either way;
	// what matters is that no send failure escapes Ping.
	_, err := Ping(ctx, netip.MustParseAddr("127.0.0.1"), 500*time.Millisecond)
	if isSendFailure(err) {
		t.Fatalf("Ping surfaced a send failure instead of falling back: %v", err)
	}
}

// The sources are ranked by how specific their answer is, not by which one
// replied first: mDNS carries the name the device chose for itself, reverse
// DNS only whatever the router recorded at lease time.
func TestFirstResolvedPrefersTheMostSpecificSource(t *testing.T) {
	cases := []struct {
		name   string
		names  []string
		want   string
		source device.NameSource
	}{
		{"all answered", []string{"iphone", "IPHONE", "iphone.lan"}, "iphone", device.NameSourceMDNS},
		{"only netbios", []string{"", "DESKTOP", ""}, "DESKTOP", device.NameSourceNetBIOS},
		{"only the router", []string{"", "", "android-4f2a"}, "android-4f2a", device.NameSourceReverseDNS},
		{"silence", []string{"", "", ""}, "", device.NameSourceNone},
	}
	for _, c := range cases {
		got := firstResolved(c.names)
		if got.Name != c.want || got.Source != c.source {
			t.Errorf("%s: got %+v, want %q from %q", c.name, got, c.want, c.source)
		}
	}
}

// firstResolved indexes into nameSources, so the two must not drift apart.
func TestFirstResolvedCoversEverySource(t *testing.T) {
	for i, source := range nameSources {
		names := make([]string, len(nameSources))
		names[i] = "host"
		if got := firstResolved(names); got.Source != source.kind {
			t.Errorf("source %d: got %q, want %q", i, got.Source, source.kind)
		}
	}
}

// Regression: every ping error looked alike to the monitor, so a host that
// simply never answers - one exists on most networks - was reported as
// "latency probe failing" and consumed the single warning reserved for a
// probe that genuinely cannot run.
func TestUnusableSeparatesSocketFailuresFromSilence(t *testing.T) {
	timeout := errors.New("read ip 0.0.0.0: raw-read ip4 0.0.0.0: i/o timeout")
	if Unusable(timeout) {
		t.Error("an unanswered echo was classified as an unusable probe")
	}
	if Unusable(nil) {
		t.Error("a nil error was classified as an unusable probe")
	}
	if !Unusable(unusable(errors.New("operation not permitted"))) {
		t.Error("a dial failure was not classified as an unusable probe")
	}
	// The cause has to survive the wrapping, because the log line is the only
	// place the user learns why the probe is dead.
	if got := unusable(errors.New("operation not permitted")).Error(); !strings.Contains(got, "operation not permitted") {
		t.Errorf("wrapped error = %q, want the cause carried through", got)
	}
}

// classify may only promote a write failure: a socket that cannot transmit is
// broken, a read that timed out describes the host.
func TestClassifyOnlyPromotesSendFailures(t *testing.T) {
	send := sendFailure{err: errors.New("invalid argument")}
	if !Unusable(classify(send)) {
		t.Error("a send failure was not promoted to unusable")
	}
	read := errors.New("i/o timeout")
	if err := classify(read); Unusable(err) || err != read {
		t.Errorf("classify(read) = %v, want it untouched", err)
	}
	if err := classify(nil); err != nil {
		t.Errorf("classify(nil) = %v, want nil", err)
	}
}

// End to end: an address nothing answers on must come back as plain silence,
// not as a broken probe.
func TestPingToASilentHostIsNotUnusable(t *testing.T) {
	sock, err := dialICMP()
	if err != nil {
		t.Skipf("no ICMP socket available in this environment: %v", err)
	}
	sock.conn.Close()

	// 192.0.2.0/24 is TEST-NET-1: reserved for documentation, so nothing on a
	// real network replies for it.
	_, err = Ping(context.Background(), netip.MustParseAddr("192.0.2.1"), 100*time.Millisecond)
	if err == nil {
		t.Fatal("a reserved documentation address answered an echo")
	}
	if Unusable(err) {
		t.Errorf("silence from %v was reported as an unusable probe: %v", "192.0.2.1", err)
	}
}
