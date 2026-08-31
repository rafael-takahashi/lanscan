package scan

import (
	"net"
	"net/netip"
	"time"

	"github.com/mdlayher/arp"

	"github.com/rafael-takahashi/lanscan/internal/netif"
)

// sightingFilter decides which ARP packets describe a host worth recording.
// It is separated from the socket so the decision can be tested without one.
type sightingFilter struct {
	self    netip.Addr
	selfMAC net.HardwareAddr
	prefix  netip.Prefix
}

func newSightingFilter(ifi *netif.Iface, selfMAC net.HardwareAddr) sightingFilter {
	return sightingFilter{self: ifi.Self, selfMAC: selfMAC, prefix: ifi.Prefix}
}

func (f sightingFilter) accept(packet *arp.Packet, at time.Time) (Sighting, bool) {
	ip, mac := packet.SenderIP, packet.SenderHardwareAddr
	if !f.isForeignLocalHost(ip, mac) {
		return Sighting{}, false
	}
	return Sighting{
		IP:  ip,
		MAC: append(net.HardwareAddr(nil), mac...),
		At:  at,
		// A reply is what our own sweep solicits; a request from another host
		// is traffic we merely overheard.
		Passive: packet.Operation == arp.OperationRequest,
	}, true
}

func (f sightingFilter) isForeignLocalHost(ip netip.Addr, mac net.HardwareAddr) bool {
	switch {
	case !ip.IsValid() || len(mac) != 6:
		return false
	// ARP probes (RFC 5227) carry a zero sender address because the host is
	// still claiming its IP, so they identify nothing yet.
	case ip.Compare(netip.IPv4Unspecified()) == 0:
		return false
	case ip == f.self || mac.String() == f.selfMAC.String():
		return false
	default:
		return f.prefix.Contains(ip)
	}
}
