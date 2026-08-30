package netif

import (
	"net/netip"
	"os"
	"testing"
)

func TestHostAtExcludesNetworkAndBroadcast(t *testing.T) {
	i := &Iface{Prefix: netip.MustParsePrefix("192.168.18.0/24")}

	if got := i.HostCount(); got != 254 {
		t.Fatalf("HostCount = %d, want 254", got)
	}
	if got := i.HostAt(0); got != netip.MustParseAddr("192.168.18.1") {
		t.Errorf("first host = %s, want .1", got)
	}
	if got := i.HostAt(253); got != netip.MustParseAddr("192.168.18.254") {
		t.Errorf("last host = %s, want .254", got)
	}
	// The broadcast address is one past the end and must stay unreachable.
	if got := i.HostAt(254); got.IsValid() {
		t.Errorf("index past the end returned %s, want the zero Addr", got)
	}
	if got := i.HostAt(-1); got.IsValid() {
		t.Errorf("negative index returned %s, want the zero Addr", got)
	}
}

func TestHostAtSmallPrefixes(t *testing.T) {
	small := &Iface{Prefix: netip.MustParsePrefix("10.0.0.0/29")}
	if got := small.HostCount(); got != 6 {
		t.Fatalf("/29 HostCount = %d, want 6", got)
	}
	if got := small.HostAt(5); got != netip.MustParseAddr("10.0.0.6") {
		t.Errorf("last /29 host = %s, want 10.0.0.6", got)
	}

	// A /31 or /32 has no network or broadcast address to exclude, so the
	// single address it describes is a host.
	point := &Iface{Prefix: netip.MustParsePrefix("10.0.0.5/32")}
	if got := point.HostCount(); got != 1 {
		t.Fatalf("/32 HostCount = %d, want 1", got)
	}
	if got := point.HostAt(0); got != netip.MustParseAddr("10.0.0.5") {
		t.Errorf("/32 host = %s, want 10.0.0.5", got)
	}
}

// A large subnet is walked a slice at a time, so it must cost arithmetic
// rather than an allocation of millions of addresses. Anything that
// materialised the range would hang or exhaust memory here.
func TestHostAtHandlesLargePrefixesLazily(t *testing.T) {
	i := &Iface{Prefix: netip.MustParsePrefix("10.0.0.0/8")}

	if got := i.HostCount(); got != 16777214 {
		t.Fatalf("/8 HostCount = %d, want 16777214", got)
	}
	cases := map[int]string{
		0:        "10.0.0.1",
		254:      "10.0.0.255",
		255:      "10.0.1.0",
		16777213: "10.255.255.254",
	}
	for index, want := range cases {
		if got := i.HostAt(index); got != netip.MustParseAddr(want) {
			t.Errorf("HostAt(%d) = %s, want %s", index, got, want)
		}
	}
}

// The gateway is only used for labelling, so a routing table we cannot read
// must yield the zero address rather than an error path.
func TestParseDefaultRoute(t *testing.T) {
	const table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"enp6s0\t0012A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n" +
		"enp6s0\t00000000\t0112A8C0\t0003\t0\t0\t100\t00000000\n"
	got := parseDefaultRoute(table)
	if want := netip.MustParseAddr("192.168.18.1"); got != want {
		t.Errorf("parseDefaultRoute = %s, want %s", got, want)
	}
	if got := parseDefaultRoute("Iface\tDestination\n"); got.IsValid() {
		t.Errorf("a table with no default route yielded %s, want the zero address", got)
	}
}

func TestPrefixMatches(t *testing.T) {
	private := netip.MustParseAddr("192.168.18.11")
	public := netip.MustParseAddr("8.8.8.8")
	prefix := netip.MustParsePrefix("192.168.18.0/24")

	if !prefixMatches(prefix, private, netip.Prefix{}) {
		t.Error("a private address should match when no subnet was requested")
	}
	if prefixMatches(netip.MustParsePrefix("8.8.8.0/24"), public, netip.Prefix{}) {
		t.Error("a public address should not be auto-selected")
	}
	if !prefixMatches(prefix, private, prefix) {
		t.Error("the explicitly requested subnet should match")
	}
	if prefixMatches(prefix, private, netip.MustParsePrefix("10.0.0.0/24")) {
		t.Error("a different subnet should not match the request")
	}
}

func TestDetectRejectsBadSubnet(t *testing.T) {
	if _, err := Detect("not-a-cidr"); err == nil {
		t.Fatal("expected an error for a malformed subnet")
	}
}

// Interface name prefixes (wlan, wlp) are conventions rather than guarantees,
// so wireless detection has to come from sysfs.
func TestIsWirelessAsksSysfs(t *testing.T) {
	if _, err := os.Stat("/sys/class/net"); err != nil {
		t.Skip("no sysfs network directory in this environment")
	}
	if isWireless("lo") {
		t.Error("the loopback interface was reported as wireless")
	}
	if isWireless("wlan-does-not-exist") {
		t.Error("a nonexistent interface was reported as wireless")
	}
	if got := wirelessSysfsPath("wlp3s0"); got != "/sys/class/net/wlp3s0/wireless" {
		t.Errorf("wirelessSysfsPath = %q", got)
	}
}
