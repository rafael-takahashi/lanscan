package main

import (
	"flag"
	"fmt"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/monitor"
	"github.com/rafael-takahashi/lanscan/internal/probe"
)

type options struct {
	subnet        string
	sweepInterval time.Duration
	missThreshold int
	forgetAfter   time.Duration
	notify        bool
	deepScan      bool
	nmapSudo      bool
	headless      bool
	showVersion   bool
}

// commandFlags holds the raw flag pointers so registration and interpretation
// stay separate; flag.Parse must run between the two.
type commandFlags struct {
	subnet      *string
	interval    *time.Duration
	miss        *int
	forgetAfter *time.Duration
	noNotify    *bool
	noDeepScan  *bool
	nmapSudo    *bool
	headless    *bool
	showVersion *bool
}

func parseFlags() options {
	flags := registerFlags()
	flag.Parse()
	return flags.options()
}

func registerFlags() commandFlags {
	defaults := monitor.DefaultConfig()
	return commandFlags{
		subnet:      flag.String("subnet", "", "subnet to watch in CIDR form (default: auto-detect from the default route)"),
		interval:    flag.Duration("interval", defaults.SweepInterval, "time between full ARP sweeps"),
		miss:        flag.Int("miss-threshold", defaults.MissThreshold, "consecutive missed sweeps before a device counts as offline"),
		forgetAfter: flag.Duration("forget-after", defaults.ForgetOffline, "drop offline devices from the table after this long (0 keeps them)"),
		noNotify:    flag.Bool("no-notify", false, "don't send desktop notifications"),
		noDeepScan:  flag.Bool("no-deep-scan", false, "skip the one-shot nmap fingerprint of new devices"),
		nmapSudo:    flag.Bool("nmap-sudo", false, "run nmap via sudo -n, needed for OS detection when not root"),
		headless:    flag.Bool("headless", false, "run without the TUI, logging events to stdout (for systemd)"),
		showVersion: flag.Bool("version", false, "print version and exit"),
	}
}

func (f commandFlags) options() options {
	return options{
		subnet:        subnetArgument(*f.subnet),
		sweepInterval: *f.interval,
		missThreshold: *f.miss,
		forgetAfter:   *f.forgetAfter,
		notify:        !*f.noNotify,
		deepScan:      !*f.noDeepScan,
		nmapSudo:      *f.nmapSudo,
		headless:      *f.headless,
		showVersion:   *f.showVersion,
	}
}

// subnetArgument accepts a bare positional subnet too, matching the shell
// script this replaces: `lanscan 192.168.1.0/24`.
func subnetArgument(flagValue string) string {
	if flagValue == "" && flag.NArg() > 0 {
		return flag.Arg(0)
	}
	return flagValue
}

func (o options) validate() error {
	if o.sweepInterval < time.Second {
		return fmt.Errorf("-interval must be at least 1s, got %s", o.sweepInterval)
	}
	if o.missThreshold < 1 {
		return fmt.Errorf("-miss-threshold must be at least 1, got %d", o.missThreshold)
	}
	if o.forgetAfter < 0 {
		return fmt.Errorf("-forget-after cannot be negative, got %s", o.forgetAfter)
	}
	return nil
}

func (o options) monitorConfig() monitor.Config {
	cfg := monitor.DefaultConfig()
	cfg.SweepInterval = o.sweepInterval
	cfg.MissThreshold = o.missThreshold
	cfg.ForgetOffline = o.forgetAfter
	cfg.DeepScanEnabled = o.deepScan
	return cfg
}

func (o options) deepScanConfig() probe.DeepScan {
	deepScan := probe.DefaultDeepScan()
	deepScan.Sudo = o.nmapSudo
	return deepScan
}
