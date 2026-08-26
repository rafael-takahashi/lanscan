// Package probe gathers per-device detail: latency, TTL, hostname and, for
// newly discovered hosts, a one-shot deep nmap fingerprint.
package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// PingResult carries what a single echo exchange told us.
type PingResult struct {
	LatencyMS float64
	// TTL as it arrived. On the same subnet there is no router to decrement
	// it, so this is the sender's initial TTL and hints at the OS family.
	TTL int
}

// echoSequence is fixed because each Ping opens its own socket; only one echo
// is ever in flight on it.
const echoSequence = 1

var echoPayload = []byte("lanscan")

func echoIdentifier() int { return os.Getpid() & 0xffff }

func Ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (PingResult, error) {
	sock, err := dialICMP()
	if err != nil {
		return PingResult{}, err
	}
	defer sock.conn.Close()

	if err := sock.applyDeadline(ctx, timeout); err != nil {
		return PingResult{}, err
	}
	sentAt, err := sock.sendEcho(ip)
	if err != nil {
		return PingResult{}, err
	}
	return sock.awaitEchoReply(ctx, ip, sentAt)
}

type icmpSocket struct {
	conn *icmp.PacketConn
	// raw determines both TTL visibility and whether echo IDs survive the
	// kernel, so it has to travel with the connection.
	raw bool
}

// dialICMP prefers a raw ICMP socket (available with CAP_NET_RAW, which we
// already hold for ARP) because only that exposes the reply's TTL.
//
// Any failure of the raw path falls back to the unprivileged ICMP datagram
// socket, which still measures latency but reports TTL 0. Failing outright
// here would leave the latency column permanently empty on any kernel that
// refuses one of the raw socket options.
func dialICMP() (icmpSocket, error) {
	if sock, err := dialRawICMP(); err == nil {
		return sock, nil
	}
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return icmpSocket{}, fmt.Errorf("no usable ICMP socket: %w", err)
	}
	return icmpSocket{conn: conn}, nil
}

func dialRawICMP() (icmpSocket, error) {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return icmpSocket{}, err
	}
	// Ask the kernel to hand us the received TTL alongside each packet.
	if err := conn.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true); err != nil {
		conn.Close()
		return icmpSocket{}, err
	}
	return icmpSocket{conn: conn, raw: true}, nil
}

func (s icmpSocket) applyDeadline(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return s.conn.SetDeadline(deadline)
}

func (s icmpSocket) sendEcho(ip netip.Addr) (time.Time, error) {
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: echoIdentifier(), Seq: echoSequence, Data: echoPayload},
	}
	wire, err := msg.Marshal(nil)
	if err != nil {
		return time.Time{}, err
	}
	dst := &net.UDPAddr{IP: net.IP(ip.AsSlice())}
	sentAt := time.Now()
	_, err = s.conn.WriteTo(wire, dst)
	return sentAt, err
}

func (s icmpSocket) awaitEchoReply(ctx context.Context, ip netip.Addr, sentAt time.Time) (PingResult, error) {
	buf := make([]byte, 1500)
	for {
		if err := ctx.Err(); err != nil {
			return PingResult{}, err
		}
		n, ttl, peer, err := s.readPacket(buf)
		if err != nil {
			return PingResult{}, err
		}
		// A raw socket sees every ICMP packet on the host, not just ours.
		if peer != ip || !s.isOwnEchoReply(icmpPayload(buf[:n])) {
			continue
		}
		return PingResult{LatencyMS: elapsedMS(sentAt), TTL: ttl}, nil
	}
}

func (s icmpSocket) isOwnEchoReply(b []byte) bool {
	msg, err := icmp.ParseMessage(int(ipv4.ICMPTypeEcho.Protocol()), b)
	if err != nil || msg.Type != ipv4.ICMPTypeEchoReply {
		return false
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok || echo.Seq != echoSequence {
		return false
	}
	// The unprivileged socket rewrites the echo ID to the kernel's own port
	// number, so only the sequence is dependable there.
	return !s.raw || echo.ID == echoIdentifier()
}

func (s icmpSocket) readPacket(buf []byte) (n, ttl int, peer netip.Addr, err error) {
	var src net.Addr
	if s.raw {
		var cm *ipv4.ControlMessage
		n, cm, src, err = s.conn.IPv4PacketConn().ReadFrom(buf)
		if cm != nil {
			ttl = cm.TTL
		}
	} else {
		n, src, err = s.conn.ReadFrom(buf)
	}
	if err != nil {
		return 0, 0, netip.Addr{}, err
	}
	peer, _ = netip.AddrFromSlice(addrToIP(src).To4())
	return n, ttl, peer, nil
}

const ipv4MinHeaderLen = 20

// icmpPayload strips a leading IPv4 header when the socket includes one.
// Linux hands raw ICMP reads over without it, but that is not universal, and a
// header left in place makes every reply fail to parse - which shows up as a
// permanently empty latency column rather than as an error.
//
// An ICMP echo reply begins with type 0, so a leading nibble of 4 can only be
// an IP header, never the message itself.
func icmpPayload(b []byte) []byte {
	if len(b) <= ipv4MinHeaderLen || b[0]>>4 != 4 {
		return b
	}
	headerLen := int(b[0]&0x0f) * 4
	if headerLen < ipv4MinHeaderLen || headerLen >= len(b) {
		return b
	}
	return b[headerLen:]
}

func addrToIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.IPAddr:
		return v.IP
	case *net.UDPAddr:
		return v.IP
	}
	return nil
}

func elapsedMS(since time.Time) float64 {
	return float64(time.Since(since).Microseconds()) / 1000
}
