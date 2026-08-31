package probe

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"

	"github.com/rafael-takahashi/lanscan/internal/device"
)

// DeepScan is the expensive one-shot fingerprint: service versions and, where
// possible, an OS match. It is slow by nature (tens of seconds per host), so
// callers run it once per newly discovered device and never on a loop.
type DeepScan struct {
	// Sudo prefixes nmap with "sudo -n". OS detection needs raw sockets, and
	// capabilities granted to this binary are not inherited by nmap.
	Sudo bool
	// TopPorts bounds the port sweep; the full 65k range would take minutes.
	TopPorts int
	// HostTimeout caps a single host's scan.
	HostTimeout string
}

// DefaultDeepScan is tuned to finish a host in well under a minute while still
// catching every port that carries a useful device-type signal.
func DefaultDeepScan() DeepScan {
	return DeepScan{TopPorts: 200, HostTimeout: "90s"}
}

// Result is what a deep scan learned. Fields are empty when nmap had nothing
// dependable to say.
type Result struct {
	OS        string
	Hostname  string
	OpenPorts []device.Port
}

func NmapAvailable() bool {
	_, err := exec.LookPath("nmap")
	return err == nil
}

// osDetectionPossible reports whether nmap can attempt OS fingerprinting,
// which requires root regardless of what capabilities this process holds.
func (d DeepScan) osDetectionPossible() bool { return d.Sudo || os.Geteuid() == 0 }

func (d DeepScan) Run(ctx context.Context, ip netip.Addr) (Result, error) {
	name, args := d.command(ip)
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return Result{}, fmt.Errorf("nmap %s: %w", ip, err)
	}
	return parseNmapXML(out)
}

func (d DeepScan) command(ip netip.Addr) (string, []string) {
	args := []string{"-sV", "-oX", "-", "-T4", "--host-timeout", d.HostTimeout,
		"--top-ports", strconv.Itoa(d.TopPorts)}
	if d.osDetectionPossible() {
		args = append(args, "-O", "--osscan-limit")
	}
	args = append(args, ip.String())
	if d.Sudo {
		return "sudo", append([]string{"-n", "nmap"}, args...)
	}
	return "nmap", args
}

// nmapRun mirrors the subset of nmap's XML output we care about.
type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Hostnames struct {
		Hostname []struct {
			Name string `xml:"name,attr"`
		} `xml:"hostname"`
	} `xml:"hostnames"`
	Ports struct {
		Port []nmapPort `xml:"port"`
	} `xml:"ports"`
	OS struct {
		Match []struct {
			Name     string `xml:"name,attr"`
			Accuracy int    `xml:"accuracy,attr"`
		} `xml:"osmatch"`
	} `xml:"os"`
}

type nmapPort struct {
	ID    int    `xml:"portid,attr"`
	Proto string `xml:"protocol,attr"`
	State struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
	} `xml:"service"`
}

// minOSAccuracy filters nmap's guesses. Below this, and especially on hosts
// with no open ports, nmap emits confident-looking matches across wildly
// unrelated device models - those are noise, not findings.
const minOSAccuracy = 90

func parseNmapXML(raw []byte) (Result, error) {
	var run nmapRun
	if err := xml.Unmarshal(raw, &run); err != nil {
		return Result{}, fmt.Errorf("parsing nmap output: %w", err)
	}
	if len(run.Hosts) == 0 {
		return Result{}, nil
	}
	host := run.Hosts[0]
	ports := openTCPPorts(host)
	return Result{
		OS:        dependableOSMatch(host, ports),
		Hostname:  firstHostname(host),
		OpenPorts: ports,
	}, nil
}

func openTCPPorts(host nmapHost) []device.Port {
	var ports []device.Port
	for _, p := range host.Ports.Port {
		if p.State.State != "open" || p.Proto != "tcp" {
			continue
		}
		ports = append(ports, device.Port{
			Number: p.ID, Name: p.Service.Name, Product: serviceProduct(p),
		})
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Number < ports[j].Number })
	return ports
}

func serviceProduct(port nmapPort) string {
	product := port.Service.Product
	if product != "" && port.Service.Version != "" {
		return product + " " + port.Service.Version
	}
	return product
}

// dependableOSMatch discards guesses nmap could not have made reliably: OS
// fingerprinting needs at least one open port to compare against a closed one.
func dependableOSMatch(host nmapHost, ports []device.Port) string {
	if len(ports) == 0 {
		return ""
	}
	for _, match := range host.OS.Match {
		if match.Accuracy >= minOSAccuracy {
			return match.Name
		}
	}
	return ""
}

func firstHostname(host nmapHost) string {
	if len(host.Hostnames.Hostname) == 0 {
		return ""
	}
	return host.Hostnames.Hostname[0].Name
}
