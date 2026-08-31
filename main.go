// Command lanscan watches the local network and shows, live, which devices
// are on it - with a desktop notification whenever one joins or leaves.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/monitor"
	"github.com/rafael-takahashi/lanscan/internal/netif"
	"github.com/rafael-takahashi/lanscan/internal/notify"
	"github.com/rafael-takahashi/lanscan/internal/probe"
	"github.com/rafael-takahashi/lanscan/internal/scan"
)

// monitorShutdownGrace bounds how long we wait for the monitor goroutine to
// unwind after the front end exits, so a wedged probe cannot hang the process.
const monitorShutdownGrace = 2 * time.Second

func main() {
	if err := run(); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "lanscan:", err)
		os.Exit(1)
	}
}

func run() error {
	opts := parseFlags()
	if opts.showVersion {
		fmt.Println("lanscan", version)
		return nil
	}
	if err := opts.validate(); err != nil {
		return err
	}

	ifi, err := netif.Detect(opts.subnet)
	if err != nil {
		return err
	}
	scanner, err := scan.New(ifi)
	if err != nil {
		return err
	}
	defer scanner.Close()

	return serve(ifi, scanner, opts)
}

func serve(ifi *netif.Iface, scanner *scan.Scanner, opts options) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := opts.monitorConfig()
	prober := probe.NewProber(opts.deepScanConfig())
	mon := monitor.New(ifi, scanner, prober, cfg)
	notifier := notify.New(opts.notify)

	// The monitor runs independently of the front end, so the TUI can exit
	// without leaving probe goroutines mid-flight.
	monitorDone := make(chan error, 1)
	go func() { monitorDone <- mon.Run(ctx) }()

	err := runFrontend(ctx, mon, ifi, notifier, opts, cfg)
	stop()
	awaitMonitor(monitorDone)
	return err
}

func runFrontend(ctx context.Context, mon *monitor.Monitor, ifi *netif.Iface,
	notifier notify.Notifier, opts options, cfg monitor.Config) error {
	if opts.headless {
		return runHeadless(ctx, mon, ifi, notifier, cfg)
	}
	return runTUI(ctx, mon, ifi, notifier)
}

func awaitMonitor(done <-chan error) {
	select {
	case <-done:
	case <-time.After(monitorShutdownGrace):
	}
}
