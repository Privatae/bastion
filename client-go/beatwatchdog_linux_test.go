//go:build linux

// A pairing's run against a Host that stops answering (beatwatchdog.go): uses
// the serve lane's fixtures (servelane_linux_test.go), so it carries the same
// build tag.

package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// fastBeats shortens the beat interval, and so the watchdog's window, for one
// test, and builds one heartbeat body first: the first body of a process
// probes whether this machine can run action ops (ops_action_linux.go
// opActionAvailable), which takes seconds once and is then cached. A window
// of a second must not be spent on that.
func fastBeats(t *testing.T, cfg *Config, every time.Duration) {
	t.Helper()
	_ = heartbeatPayload(cfg, nil, "box", "pub")
	oI := beatInterval
	beatInterval = every
	t.Cleanup(func() { beatInterval = oI })
}

// The 2026-10-27 stall: the Host takes the heartbeat and never answers, and
// the beat stays out (its own deadline is set far past the test, standing in
// for anything that holds the beat loop). The run returns by itself within its
// watchdog window, so the supervisor builds it again from the pairing's file,
// instead of serving nothing until someone restarts the service. It gives its
// git proxy port back as it returns, because the new run listens on it again.
func TestARunWhoseHostNeverAnswersAHeartbeatIsRebuilt(t *testing.T) {
	h, cfg := serveLaneBox(t, "beat-silent.example.test")
	fastBeats(t, cfg, 100*time.Millisecond)
	oB := hostBeatTimeout
	hostBeatTimeout = time.Hour
	t.Cleanup(func() { hostBeatTimeout = oB })
	arrived, release := make(chan struct{}, 1), make(chan struct{})
	h.mu.Lock()
	h.beatArrived, h.beatRelease = arrived, release
	h.mu.Unlock()
	t.Cleanup(func() { close(release) })
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.GitProxyAddr = free.Addr().String()
	_ = free.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runPairing(ctx, cfg) }()
	select {
	case <-arrived:
	case err := <-done:
		t.Fatalf("the run ended before any beat reached the Host: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("no beat reached the Host")
	}
	select {
	case err := <-done:
		if !errors.Is(err, errBeatSilent) {
			t.Fatalf("the run ended with %v, want errBeatSilent", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run kept going with no heartbeat answered for 10 s (window " +
			beatWatchdogAfter().String() + "); it stays parked until someone restarts the service")
	}
	again, err := net.Listen("tcp", cfg.GitProxyAddr)
	if err != nil {
		t.Fatalf("the stopped run kept its git proxy port, so the run built again cannot listen on it: %v", err)
	}
	_ = again.Close()
}

// A Host that answers every beat keeps its run, well past the watchdog's
// window.
func TestARunWhoseHostAnswersIsNeverRebuilt(t *testing.T) {
	_, cfg := serveLaneBox(t, "beat-answered.example.test")
	fastBeats(t, cfg, 100*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runPairing(ctx, cfg) }()
	select {
	case err := <-done:
		t.Fatalf("a run whose Host answers ended: %v", err)
	case <-time.After(3 * beatWatchdogAfter()):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a stopped run returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the run did not stop")
	}
}
