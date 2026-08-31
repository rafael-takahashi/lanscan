package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/rafael-takahashi/lanscan/internal/device"
)

const (
	mdnsGroupAddress = "224.0.0.251:5353"
	netbiosPort      = 137
	defaultQueryWait = 2 * time.Second
)

// nameSource is one way of asking a host its name, paired with the label for
// whoever answered. Which source replies is itself a signal about the host,
// so the winner is reported alongside the name rather than discarded.
type nameSource struct {
	kind    device.NameSource
	resolve func(context.Context, netip.Addr) string
}

// nameSources are ordered most to least trustworthy, not fastest first. mDNS
// carries the name the device chose for itself; reverse DNS carries whatever
// the router recorded at lease time, which is often stale or generic. So a
// slower, more specific answer still outranks a quick vague one.
var nameSources = []nameSource{
	{device.NameSourceMDNS, mdnsName},
	{device.NameSourceNetBIOS, netbiosName},
	{device.NameSourceReverseDNS, reverseDNS},
}

// NameResult is a resolved hostname and the protocol that supplied it.
type NameResult struct {
	Name   string
	Source device.NameSource
}

// Hostname queries every name source in parallel, because each can time out
// independently and the slowest must not gate the rest. It waits for all of
// them: returning on the first reply would rank the sources by latency, and
// the nearest responder is usually the least specific one.
func Hostname(ctx context.Context, ip netip.Addr, timeout time.Duration) NameResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return firstResolved(gatherNames(ctx, ip))
}

func gatherNames(ctx context.Context, ip netip.Addr) []string {
	names := make([]string, len(nameSources))
	var wg sync.WaitGroup
	for i, source := range nameSources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			names[i] = normalizeName(source.resolve(ctx, ip))
		}()
	}
	wg.Wait()
	return names
}

// firstResolved picks the most specific source that answered, pairing the name
// with its origin. names is indexed by nameSources.
func firstResolved(names []string) NameResult {
	for i, name := range names {
		if name != "" {
			return NameResult{Name: name, Source: nameSources[i].kind}
		}
	}
	return NameResult{}
}

func normalizeName(name string) string {
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	// ".local" is noise once every mDNS name carries it.
	return strings.TrimSuffix(name, ".local")
}

func reverseDNS(ctx context.Context, ip netip.Addr) string {
	var resolver net.Resolver
	names, err := resolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return names[0]
}

func mdnsName(ctx context.Context, ip netip.Addr) string {
	query, err := buildReversePTRQuery(ip)
	if err != nil {
		return ""
	}
	reply, err := sendMulticastQuery(ctx, mdnsGroupAddress, query)
	if err != nil {
		return ""
	}
	return firstPTRAnswer(reply)
}

func buildReversePTRQuery(ip netip.Addr) ([]byte, error) {
	name, err := dnsmessage.NewName(reverseARPAName(ip))
	if err != nil {
		return nil, err
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	question := dnsmessage.Question{
		Name: name,
		Type: dnsmessage.TypePTR,
		// The top class bit is mDNS's "unicast response requested" flag.
		// Without it the answer goes to the multicast group and this
		// unjoined socket never sees it.
		Class: dnsmessage.Class(uint16(dnsmessage.ClassINET) | mdnsUnicastResponseBit),
	}
	if err := builder.Question(question); err != nil {
		return nil, err
	}
	return builder.Finish()
}

const mdnsUnicastResponseBit = 0x8000

func firstPTRAnswer(reply []byte) string {
	parser, ok := startAnswerSection(reply)
	if !ok {
		return ""
	}
	for {
		header, err := parser.AnswerHeader()
		if err != nil {
			return ""
		}
		if header.Type == dnsmessage.TypePTR {
			return ptrName(parser)
		}
		if parser.SkipAnswer() != nil {
			return ""
		}
	}
}

func startAnswerSection(reply []byte) (*dnsmessage.Parser, bool) {
	var parser dnsmessage.Parser
	if _, err := parser.Start(reply); err != nil {
		return nil, false
	}
	if parser.SkipAllQuestions() != nil {
		return nil, false
	}
	return &parser, true
}

func ptrName(parser *dnsmessage.Parser) string {
	record, err := parser.PTRResource()
	if err != nil {
		return ""
	}
	return record.PTR.String()
}

// reverseARPAName renders 192.168.1.5 as 5.1.168.192.in-addr.arpa.
func reverseARPAName(ip netip.Addr) string {
	b := ip.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
}

func sendMulticastQuery(ctx context.Context, group string, query []byte) ([]byte, error) {
	dst, err := net.ResolveUDPAddr("udp4", group)
	if err != nil {
		return nil, err
	}
	conn, err := listenUDP(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.WriteToUDP(query, dst); err != nil {
		return nil, err
	}
	return readDatagram(conn)
}

// netbiosName sends a NBSTAT node status request (the wire format behind
// nbtscan). Windows hosts answer it even with no shares published.
func netbiosName(ctx context.Context, ip netip.Addr) string {
	conn, err := listenUDP(ctx)
	if err != nil {
		return ""
	}
	defer conn.Close()
	dst := &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: netbiosPort}
	if _, err := conn.WriteToUDP(nbstatQuery(), dst); err != nil {
		return ""
	}
	reply, err := readDatagram(conn)
	if err != nil {
		return ""
	}
	return parseNBStat(reply)
}

func listenUDP(ctx context.Context) (*net.UDPConn, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultQueryWait)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func readDatagram(conn *net.UDPConn) ([]byte, error) {
	buf := make([]byte, 1500)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func nbstatQuery() []byte {
	header := []byte{
		0x13, 0x37, // transaction ID
		0x00, 0x00, // flags: standard query
		0x00, 0x01, // one question
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // no answer/authority/additional
	}
	query := append(header, encodeNetBIOSName("*")...)
	return append(query,
		0x00, 0x21, // type NBSTAT
		0x00, 0x01, // class IN
	)
}

// encodeNetBIOSName applies first-level encoding: the name is NUL-padded to 16
// bytes, then every byte becomes two nibbles offset by 'A'.
func encodeNetBIOSName(name string) []byte {
	padded := make([]byte, 16)
	copy(padded, name)
	encoded := make([]byte, 0, 34)
	encoded = append(encoded, 0x20)
	for _, c := range padded {
		encoded = append(encoded, 'A'+(c>>4), 'A'+(c&0x0f))
	}
	return append(encoded, 0x00)
}

const (
	// nbstatNamesOffset is the fixed distance to the name count in a node
	// status reply: 12-byte header + 34-byte encoded name + 10 bytes of
	// type/class/TTL and rdata length.
	nbstatNamesOffset = 12 + 34 + 10
	// nbstatEntrySize is a 15-byte name + 1-byte suffix + 2-byte flags.
	nbstatEntrySize       = 18
	nbstatWorkstationType = 0x00
	nbstatGroupNameFlag   = 0x8000
	nbstatNameFieldLength = 15
)

func parseNBStat(reply []byte) string {
	entries, ok := nbstatEntries(reply)
	if !ok {
		return ""
	}
	for _, entry := range entries {
		if name, ok := workstationName(entry); ok {
			return name
		}
	}
	return ""
}

func nbstatEntries(reply []byte) ([][]byte, bool) {
	if len(reply) <= nbstatNamesOffset {
		return nil, false
	}
	count := int(reply[nbstatNamesOffset])
	entries := make([][]byte, 0, count)
	for i, at := 0, nbstatNamesOffset+1; i < count; i, at = i+1, at+nbstatEntrySize {
		if at+nbstatEntrySize > len(reply) {
			return nil, false
		}
		entries = append(entries, reply[at:at+nbstatEntrySize])
	}
	return entries, true
}

func workstationName(entry []byte) (string, bool) {
	suffix := entry[nbstatNameFieldLength]
	flags := uint16(entry[16])<<8 | uint16(entry[17])
	// Group (workgroup/domain) names share the workstation suffix but are not
	// this machine's name.
	if suffix != nbstatWorkstationType || flags&nbstatGroupNameFlag != 0 {
		return "", false
	}
	name := strings.TrimSpace(string(entry[:nbstatNameFieldLength]))
	return name, name != ""
}
