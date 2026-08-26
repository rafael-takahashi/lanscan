// Package oui resolves MAC address prefixes to hardware vendor names.
//
// It prefers databases already installed on the system (nmap's mac-prefixes
// file, or hwdata's oui.txt) so we don't have to ship a 1MB+ table. If none
// is found, lookups degrade gracefully to an empty vendor rather than failing.
package oui

import (
	"bufio"
	"io"
	"net"
	"os"
	"strings"
	"sync"
)

// Candidate database locations, in order of preference. nmap's format is the
// cheapest to parse, so it comes first.
var dbPaths = []string{
	"/usr/share/nmap/nmap-mac-prefixes",
	"/usr/local/share/nmap/nmap-mac-prefixes",
	"/usr/share/hwdata/oui.txt",
	"/usr/share/misc/oui.txt",
	"/var/lib/ieee-data/oui.txt",
}

// DB maps a 24-bit OUI prefix (uppercase hex, no separators) to a vendor name.
type DB struct {
	once    sync.Once
	entries map[string]string
	source  string
}

var defaultDB DB

// Lookup returns the vendor for mac, or "" if unknown. It is safe for
// concurrent use; the database is loaded once on first call.
func Lookup(mac net.HardwareAddr) string { return defaultDB.Lookup(mac) }

// Source reports which database file was loaded, or "" if none was found.
func Source() string { defaultDB.load(); return defaultDB.source }

func (d *DB) Lookup(mac net.HardwareAddr) string {
	if len(mac) < 3 {
		return ""
	}
	d.load()
	return d.entries[prefix(mac)]
}

func prefix(mac net.HardwareAddr) string {
	const hexDigits = "0123456789ABCDEF"
	b := make([]byte, 0, 6)
	for _, c := range mac[:3] {
		b = append(b, hexDigits[c>>4], hexDigits[c&0x0f])
	}
	return string(b)
}

func (d *DB) load() {
	d.once.Do(func() {
		d.entries = map[string]string{}
		for _, p := range dbPaths {
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			n := d.parse(f, strings.HasSuffix(p, "oui.txt"))
			f.Close()
			if n > 0 {
				d.source = p
				return
			}
		}
	})
}

// parse reads either the nmap format ("<6 hex> <vendor>") or the IEEE
// oui.txt format ("XX-XX-XX   (hex)\t\tVendor"). Returns entries added.
func (d *DB) parse(r io.Reader, ieee bool) int {
	added := 0
	scanner := bufio.NewScanner(r)
	// oui.txt has lines far longer than the default 64KB token limit.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		prefix, vendor, ok := parseLine(scanner.Text(), ieee)
		if !ok {
			continue
		}
		// Both formats list the most specific entry first; keep it.
		if _, duplicate := d.entries[prefix]; duplicate {
			continue
		}
		d.entries[prefix] = vendor
		added++
	}
	return added
}

func parseLine(line string, ieee bool) (prefix, vendor string, ok bool) {
	if line == "" || line[0] == '#' {
		return "", "", false
	}
	if ieee {
		prefix, vendor = splitIEEELine(line)
	} else {
		prefix, vendor = splitNmapLine(line)
	}
	return prefix, vendor, len(prefix) == 6 && vendor != ""
}

func splitIEEELine(line string) (prefix, vendor string) {
	marker := strings.Index(line, "(hex)")
	if marker < 0 {
		return "", ""
	}
	separators := strings.NewReplacer("-", "", ":", "")
	prefix = strings.ToUpper(separators.Replace(strings.TrimSpace(line[:marker])))
	return prefix, strings.TrimSpace(line[marker+len("(hex)"):])
}

func splitNmapLine(line string) (prefix, vendor string) {
	gap := strings.IndexAny(line, " \t")
	if gap < 0 {
		return "", ""
	}
	return strings.ToUpper(strings.TrimSpace(line[:gap])), strings.TrimSpace(line[gap+1:])
}
