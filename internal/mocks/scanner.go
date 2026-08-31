// Package mocks holds the shared test doubles for lanscan's interfaces.
//
// They live here rather than beside each test so that every package exercises
// the same substitute, and so a change to an interface breaks one file instead
// of a dozen inline stubs.
package mocks

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/rafael-takahashi/lanscan/internal/scan"
)

// Scanner is a substitute for monitor.Scanner. Tests push sightings through
// Emit instead of waiting on a real ARP socket.
type Scanner struct {
	mu        sync.Mutex
	sweeps    int
	swept     [][]netip.Addr
	sweepErr  error
	listenErr error

	sightings chan scan.Sighting
	closeOnce sync.Once
}

func NewScanner(buffer int) *Scanner {
	return &Scanner{sightings: make(chan scan.Sighting, buffer)}
}

func (s *Scanner) Sightings() <-chan scan.Sighting { return s.sightings }

// Emit delivers a sighting as though it had been observed on the wire.
func (s *Scanner) Emit(sighting scan.Sighting) { s.sightings <- sighting }

// CloseSightings ends the stream, which tells a monitor to stop.
func (s *Scanner) CloseSightings() {
	s.closeOnce.Do(func() { close(s.sightings) })
}

// Listen blocks until the context ends, mirroring the real scanner's lifetime.
func (s *Scanner) Listen(ctx context.Context) error {
	s.mu.Lock()
	err := s.listenErr
	s.mu.Unlock()
	if err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

func (s *Scanner) Sweep(ctx context.Context, targets []netip.Addr, spacing time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweeps++
	s.swept = append(s.swept, append([]netip.Addr(nil), targets...))
	return s.sweepErr
}

// SweptTargets returns the address list handed to each sweep, so tests can
// assert on what was asked rather than only on how often.
func (s *Scanner) SweptTargets() [][]netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]netip.Addr(nil), s.swept...)
}

func (s *Scanner) SweepCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sweeps
}

func (s *Scanner) FailSweep(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepErr = err
}

func (s *Scanner) FailListen(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listenErr = err
}
