package main

import (
	"strings"
	"testing"
	"time"
)

func validOptions() options {
	return options{sweepInterval: 10 * time.Second, missThreshold: 2, forgetAfter: time.Minute}
}

func TestValidateAcceptsDefaults(t *testing.T) {
	if err := validOptions().validate(); err != nil {
		t.Fatalf("default options rejected: %v", err)
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*options)
		mustSay string
	}{
		// A sub-second sweep would start the next scan before the previous
		// one's replies arrived.
		{"sub-second interval", func(o *options) { o.sweepInterval = 500 * time.Millisecond }, "-interval"},
		{"zero interval", func(o *options) { o.sweepInterval = 0 }, "-interval"},
		// Zero misses would mean declaring a device offline without evidence.
		{"zero miss threshold", func(o *options) { o.missThreshold = 0 }, "-miss-threshold"},
		{"negative miss threshold", func(o *options) { o.missThreshold = -1 }, "-miss-threshold"},
		{"negative forget window", func(o *options) { o.forgetAfter = -time.Second }, "-forget-after"},
	}
	for _, c := range cases {
		opts := validOptions()
		c.mutate(&opts)
		err := opts.validate()
		if err == nil {
			t.Errorf("%s: accepted but should have been rejected", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.mustSay) {
			t.Errorf("%s: error %q does not name the offending flag %s", c.name, err, c.mustSay)
		}
	}
}

// Zero is the documented way to keep offline devices forever, so it must not
// be caught by the negative check.
func TestValidateAllowsZeroForgetWindow(t *testing.T) {
	opts := validOptions()
	opts.forgetAfter = 0
	if err := opts.validate(); err != nil {
		t.Errorf("forget-after=0 rejected: %v", err)
	}
}

func TestMonitorConfigCarriesOptions(t *testing.T) {
	opts := options{
		sweepInterval: 30 * time.Second,
		missThreshold: 5,
		forgetAfter:   2 * time.Hour,
		deepScan:      false,
	}
	cfg := opts.monitorConfig()

	if cfg.SweepInterval != opts.sweepInterval || cfg.MissThreshold != opts.missThreshold {
		t.Errorf("sweep settings not carried: %+v", cfg)
	}
	if cfg.ForgetOffline != opts.forgetAfter {
		t.Errorf("ForgetOffline = %v, want %v", cfg.ForgetOffline, opts.forgetAfter)
	}
	if cfg.DeepScanEnabled {
		t.Error("-no-deep-scan did not disable the deep scan")
	}
}

func TestDeepScanConfigCarriesSudo(t *testing.T) {
	if (options{nmapSudo: true}).deepScanConfig().Sudo != true {
		t.Error("-nmap-sudo not carried into the deep scan config")
	}
	if (options{}).deepScanConfig().Sudo {
		t.Error("sudo enabled without -nmap-sudo")
	}
}
