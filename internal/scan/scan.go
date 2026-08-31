// Package scan discovers hosts on the local segment via ARP.
//
// A single raw socket serves two purposes at once. An active sweep broadcasts
// a request for each address it is handed, and a reader goroutine consumes
// every ARP packet the interface sees - replies to our own requests, and the
// unsolicited requests and announcements devices emit when they join. The
// second half is what makes joins appear the moment they happen instead of on
// the next sweep tick.
package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/mdlayher/arp"

	"github.com/rafael-takahashi/lanscan/internal/netif"
)

// Sighting is one host observed on the wire.
type Sighting struct {
	IP      netip.Addr
	MAC     net.HardwareAddr
	At      time.Time
	Passive bool // observed from unsolicited traffic rather than our sweep
}

// readTimeout bounds how long a blocking read waits before we re-check ctx.
const readTimeout = 500 * time.Millisecond

const sightingBuffer = 256

type Scanner struct {
	ifi       *netif.Iface
	client    *arp.Client
	filter    sightingFilter
	sightings chan Sighting
}

func New(ifi *netif.Iface) (*Scanner, error) {
	client, err := arp.Dial(ifi.Interface)
	if err != nil {
		return nil, dialError(ifi, err)
	}
	return &Scanner{
		ifi:       ifi,
		client:    client,
		filter:    newSightingFilter(ifi, client.HardwareAddr()),
		sightings: make(chan Sighting, sightingBuffer),
	}, nil
}

func dialError(ifi *netif.Iface, err error) error {
	if !errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("opening ARP socket on %s: %w", ifi.Name, err)
	}
	exe, _ := os.Executable()
	return fmt.Errorf("opening a raw ARP socket on %s needs CAP_NET_RAW.\n"+
		"Grant it once with:\n    sudo setcap cap_net_raw+ep %s\n(original error: %w)",
		ifi.Name, exe, err)
}

func (s *Scanner) Close() error { return s.client.Close() }

// Sightings delivers every host observation. It is closed when Listen returns.
func (s *Scanner) Sightings() <-chan Sighting { return s.sightings }

func (s *Scanner) Listen(ctx context.Context) error {
	defer close(s.sightings)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		packet, err := s.readPacket(ctx)
		if err != nil {
			return err
		}
		if packet == nil {
			continue
		}
		sighting, ok := s.filter.accept(packet, time.Now())
		if !ok {
			continue
		}
		if err := s.publish(ctx, sighting); err != nil {
			return err
		}
	}
}

// readPacket returns a nil packet, and no error, when the read simply timed
// out - that is the loop's cue to re-check the context rather than an failure.
func (s *Scanner) readPacket(ctx context.Context) (*arp.Packet, error) {
	if err := s.client.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		return nil, err
	}
	packet, _, err := s.client.Read()
	if err == nil {
		return packet, nil
	}
	if isTimeout(err) {
		return nil, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return nil, fmt.Errorf("reading ARP: %w", err)
}

func (s *Scanner) publish(ctx context.Context, sighting Sighting) error {
	select {
	case s.sightings <- sighting:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Sweep broadcasts an ARP request for each of the given addresses. Results
// arrive asynchronously on the sightings channel; this returns as soon as the
// last request is written.
//
// Which addresses to ask about is the monitor's decision, not the scanner's:
// the cost of a sweep is the length of this list, and keeping that bounded is
// what lets a large subnet be monitored at all.
//
// Requests are spaced apart so a /24 doesn't hand the kernel 254 frames at
// once, which on Wi-Fi tends to drop replies rather than deliver them faster.
func (s *Scanner) Sweep(ctx context.Context, targets []netip.Addr, spacing time.Duration) error {
	ticker := time.NewTicker(spacing)
	defer ticker.Stop()
	for _, ip := range targets {
		// Our own address is answered by the kernel, not by the wire, and an
		// invalid one is a caller's off-by-one - neither is worth a frame.
		if ip == s.ifi.Self || !ip.IsValid() {
			continue
		}
		if err := s.request(ip); err != nil {
			return err
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (s *Scanner) request(ip netip.Addr) error {
	if err := s.client.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if err := s.client.Request(ip); err != nil && !isTimeout(err) {
		return fmt.Errorf("ARP request for %s: %w", ip, err)
	}
	return nil
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
