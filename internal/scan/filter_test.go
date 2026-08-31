package scan

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/mdlayher/arp"

	"github.com/rafael-takahashi/lanscan/internal/netif"
)

func testFilter() sightingFilter {
	ifi := &netif.Iface{
		Self:   netip.MustParseAddr("192.168.18.11"),
		Prefix: netip.MustParsePrefix("192.168.18.0/24"),
	}
	return newSightingFilter(ifi, net.HardwareAddr{0x30, 0x56, 0x0f, 0x1d, 0x1c, 0x4e})
}

func packetFrom(ip string, mac net.HardwareAddr, op arp.Operation) *arp.Packet {
	return &arp.Packet{
		Operation:          op,
		SenderIP:           netip.MustParseAddr(ip),
		SenderHardwareAddr: mac,
	}
}

var peerMAC = net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}

func TestAcceptRecordsPeer(t *testing.T) {
	got, ok := testFilter().accept(packetFrom("192.168.18.5", peerMAC, arp.OperationReply), time.Now())
	if !ok {
		t.Fatal("a normal peer reply was rejected")
	}
	if got.IP != netip.MustParseAddr("192.168.18.5") {
		t.Errorf("IP = %s", got.IP)
	}
	if got.MAC.String() != peerMAC.String() {
		t.Errorf("MAC = %s", got.MAC)
	}
}

// The MAC must be copied: the ARP client reuses its receive buffer, so
// retaining the slice would let a later packet rewrite a recorded sighting.
func TestAcceptCopiesMAC(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	got, ok := testFilter().accept(packetFrom("192.168.18.5", mac, arp.OperationReply), time.Now())
	if !ok {
		t.Fatal("packet rejected")
	}
	mac[0] = 0xff
	if got.MAC[0] == 0xff {
		t.Error("sighting aliases the caller's MAC buffer")
	}
}

// An unsolicited request is how a joining device announces itself; it must be
// recorded, and marked as passively observed rather than solicited by us.
func TestAcceptMarksPassiveForRequests(t *testing.T) {
	got, _ := testFilter().accept(packetFrom("192.168.18.5", peerMAC, arp.OperationRequest), time.Now())
	if !got.Passive {
		t.Error("an overheard request should be marked passive")
	}
	got, _ = testFilter().accept(packetFrom("192.168.18.5", peerMAC, arp.OperationReply), time.Now())
	if got.Passive {
		t.Error("a reply to our own sweep should not be marked passive")
	}
}

func TestAcceptRejects(t *testing.T) {
	selfMAC := net.HardwareAddr{0x30, 0x56, 0x0f, 0x1d, 0x1c, 0x4e}
	cases := []struct {
		name   string
		packet *arp.Packet
	}{
		{"our own IP", packetFrom("192.168.18.11", peerMAC, arp.OperationReply)},
		{"our own MAC", packetFrom("192.168.18.99", selfMAC, arp.OperationReply)},
		{"outside the subnet", packetFrom("10.0.0.5", peerMAC, arp.OperationReply)},
		{"ARP probe with no sender IP", packetFrom("0.0.0.0", peerMAC, arp.OperationRequest)},
		{"short hardware address", &arp.Packet{
			SenderIP:           netip.MustParseAddr("192.168.18.5"),
			SenderHardwareAddr: net.HardwareAddr{0x02, 0x11},
		}},
		{"no sender address at all", &arp.Packet{SenderHardwareAddr: peerMAC}},
	}
	for _, c := range cases {
		if _, ok := testFilter().accept(c.packet, time.Now()); ok {
			t.Errorf("%s: packet was accepted but should have been rejected", c.name)
		}
	}
}
