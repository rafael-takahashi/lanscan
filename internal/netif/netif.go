// Package netif discovers which interface and IPv4 subnet to monitor.
package netif

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

// Iface describes the local interface we scan from.
type Iface struct {
	*net.Interface
	Self    netip.Addr   // our own IPv4 on this interface
	Prefix  netip.Prefix // the subnet to sweep
	Gateway netip.Addr   // default gateway, if we could determine it
	// Wireless records that we scan from a Wi-Fi radio, whose own jitter
	// contaminates every latency measurement taken through it.
	Wireless bool
}

// Detect picks the interface serving the given subnet, or - when subnet is
// empty - the first up, non-loopback interface holding a private IPv4 address.
func Detect(subnet string) (*Iface, error) {
	wanted, err := parseWantedPrefix(subnet)
	if err != nil {
		return nil, err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, candidate := range interfaces {
		if found := matchInterface(candidate, wanted); found != nil {
			return found, nil
		}
	}
	if wanted.IsValid() {
		return nil, fmt.Errorf("no up interface holds an address in %s", wanted)
	}
	return nil, fmt.Errorf("no up interface with a private IPv4 address found")
}

func parseWantedPrefix(subnet string) (netip.Prefix, error) {
	if subnet == "" {
		return netip.Prefix{}, nil
	}
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid subnet %q: %w", subnet, err)
	}
	return prefix.Masked(), nil
}

func matchInterface(candidate net.Interface, wanted netip.Prefix) *Iface {
	if !usable(candidate) {
		return nil
	}
	addrs, err := candidate.Addrs()
	if err != nil {
		return nil
	}
	for _, addr := range addrs {
		self, prefix, ok := ipv4Of(addr)
		if !ok || !prefixMatches(prefix, self, wanted) {
			continue
		}
		return &Iface{Interface: &candidate, Self: self, Prefix: prefix,
			Gateway: defaultGateway(), Wireless: isWireless(candidate.Name)}
	}
	return nil
}

func usable(candidate net.Interface) bool {
	return candidate.Flags&net.FlagUp != 0 &&
		candidate.Flags&net.FlagLoopback == 0 &&
		len(candidate.HardwareAddr) == 6
}

func ipv4Of(addr net.Addr) (netip.Addr, netip.Prefix, bool) {
	ipNet, ok := addr.(*net.IPNet)
	if !ok {
		return netip.Addr{}, netip.Prefix{}, false
	}
	self, ok := netip.AddrFromSlice(ipNet.IP.To4())
	if !ok {
		return netip.Addr{}, netip.Prefix{}, false
	}
	ones, _ := ipNet.Mask.Size()
	return self, netip.PrefixFrom(self, ones).Masked(), true
}

// prefixMatches accepts either the explicitly requested subnet or, when none
// was given, any private address - a public one is not a LAN to monitor.
func prefixMatches(prefix netip.Prefix, self netip.Addr, wanted netip.Prefix) bool {
	if wanted.IsValid() {
		return prefix == wanted
	}
	return self.IsPrivate()
}

// HostCount is how many usable host addresses the subnet holds, excluding the
// network and broadcast addresses. A /31 or /32 has neither, so it counts as
// the single address it describes.
func (i *Iface) HostCount() int {
	bits := i.Prefix.Bits()
	if bits >= 31 {
		return 1
	}
	return int(uint64(1)<<(32-bits)) - 2
}

// HostAt returns the index-th usable host address, counting from the first
// after the network address. Indices outside the subnet yield the zero Addr.
//
// Addresses are generated on demand rather than materialised as a slice: a
// sweep walks a slice of the range per tick, and a large subnet must not cost
// an allocation of millions of addresses to ask about a few hundred of them.
func (i *Iface) HostAt(index int) netip.Addr {
	if index < 0 || index >= i.HostCount() {
		return netip.Addr{}
	}
	if i.Prefix.Bits() >= 31 {
		return i.Prefix.Addr()
	}
	return addrFromUint32(toUint32(i.Prefix.Masked().Addr()) + 1 + uint32(index))
}

func toUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func addrFromUint32(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// isWireless asks sysfs, which exposes a wireless directory only for
// interfaces backed by a radio. Name prefixes (wlan, wlp) are conventions the
// kernel does not guarantee, so they are not a substitute.
func isWireless(name string) bool {
	_, err := os.Stat(wirelessSysfsPath(name))
	return err == nil
}

func wirelessSysfsPath(name string) string {
	return "/sys/class/net/" + name + "/wireless"
}

// defaultGateway reads the kernel routing table for the IPv4 default route.
// Failure is not fatal: the gateway is only used for labelling a row.
func defaultGateway() netip.Addr {
	table, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return netip.Addr{}
	}
	return parseDefaultRoute(string(table))
}

func parseDefaultRoute(table string) netip.Addr {
	for _, line := range strings.Split(table, "\n")[1:] {
		fields := strings.Fields(line)
		// Fields: Iface Destination Gateway Flags ...
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		if gateway, ok := parseLittleEndianIP(fields[2]); ok {
			return gateway
		}
	}
	return netip.Addr{}
}

// parseLittleEndianIP decodes the byte-reversed hex form /proc/net/route uses.
func parseLittleEndianIP(hex string) (netip.Addr, bool) {
	var raw uint32
	if _, err := fmt.Sscanf(hex, "%08X", &raw); err != nil {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{byte(raw), byte(raw >> 8), byte(raw >> 16), byte(raw >> 24)}), true
}
