package oui

import (
	"net"
	"strings"
	"testing"
)

func mac(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(s)
	if err != nil {
		t.Fatalf("ParseMAC(%q): %v", s, err)
	}
	return m
}

func TestParseNmapFormat(t *testing.T) {
	const src = `# comment line
000C29 VMware
001A2B Ayecom Technology
`
	var db DB
	db.entries = map[string]string{}
	if n := db.parse(strings.NewReader(src), false); n != 2 {
		t.Fatalf("parsed %d entries, want 2", n)
	}
	db.once.Do(func() {}) // mark loaded so Lookup doesn't re-read from disk

	if got := db.Lookup(mac(t, "00:0c:29:11:22:33")); got != "VMware" {
		t.Errorf("Lookup = %q, want VMware", got)
	}
}

func TestParseIEEEFormat(t *testing.T) {
	const src = "00-1B-63   (hex)\t\tApple, Inc.\n" +
		"  001B63     (base 16)\t\tApple, Inc.\n"
	var db DB
	db.entries = map[string]string{}
	if n := db.parse(strings.NewReader(src), true); n != 1 {
		t.Fatalf("parsed %d entries, want 1", n)
	}
	db.once.Do(func() {})

	if got := db.Lookup(mac(t, "00:1b:63:aa:bb:cc")); got != "Apple, Inc." {
		t.Errorf("Lookup = %q, want %q", got, "Apple, Inc.")
	}
}

func TestLookupUnknownAndShort(t *testing.T) {
	var db DB
	db.entries = map[string]string{}
	db.once.Do(func() {})

	if got := db.Lookup(mac(t, "aa:bb:cc:dd:ee:ff")); got != "" {
		t.Errorf("unknown OUI returned %q, want empty", got)
	}
	if got := db.Lookup(net.HardwareAddr{0x01, 0x02}); got != "" {
		t.Errorf("short address returned %q, want empty", got)
	}
}

// The system databases are the whole point of this package, so check that at
// least one is present and parses - skipping rather than failing on a machine
// that simply doesn't ship one.
func TestSystemDatabase(t *testing.T) {
	src := Source()
	if src == "" {
		t.Skip("no system OUI database installed")
	}
	if got := Lookup(mac(t, "00:0c:29:00:00:01")); got == "" {
		t.Errorf("well-known VMware OUI not found in %s", src)
	}
}
