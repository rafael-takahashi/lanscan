package netif

import (
	"net/netip"
	"os"
	"testing"
)

func TestHostsExcludesNetworkAndBroadcast(t *testing.T) {
	i := &Iface{Prefix: netip.MustParsePrefix("192.168.18.0/24")}
	hosts, err := i.Hosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 254 {
		t.Fatalf("got %d hosts, want 254", len(hosts))
	}
	if hosts[0] != netip.MustParseAddr("192.168.18.1") {
		t.Errorf("first host = %s, want .1", hosts[0])
	}
	if last := hosts[len(hosts)-1]; last != netip.MustParseAddr("192.168.18.254") {
		t.Errorf("last host = %s, want .254", last)
	}
}

func TestHostsSmallPrefix(t *testing.T) {
	i := &Iface{Prefix: netip.MustParsePrefix("10.0.0.0/29")}
	hosts, err := i.Hosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 6 {
		t.Fatalf("got %d hosts, want 6", len(hosts))
	}
	if hosts[len(hosts)-1] != netip.MustParseAddr("10.0.0.6") {
		t.Errorf("last host = %s, want 10.0.0.6", hosts[len(hosts)-1])
	}
}

func TestHostsRejectsHugePrefix(t *testing.T) {
	i := &Iface{Prefix: netip.MustParsePrefix("10.0.0.0/8")}
	if _, err := i.Hosts(); err == nil {
		t.Fatal("expected /8 to be rejected as too large to sweep")
	}
}

func TestBroadcastAddr(t *testing.T) {
	cases := map[string]string{
		"192.168.18.0/24": "192.168.18.255",
		"10.0.0.0/29":     "10.0.0.7",
		"172.16.0.0/16":   "172.16.255.255",
	}
	for prefix, want := range cases {
		got := broadcastAddr(netip.MustParsePrefix(prefix))
		if got != netip.MustParseAddr(want) {
			t.Errorf("broadcastAddr(%s) = %s, want %s", prefix, got, want)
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
