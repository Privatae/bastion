package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Silence for the whole window fires the watchdog; an answer inside the
// window moves it on; a run that ends first hears nothing.
func TestTheBeatWatchdogFiresOnlyAfterAWholeWindowWithNoAnswer(t *testing.T) {
	const after = 200 * time.Millisecond

	w := newBeatWatchdog(time.Minute)
	start := time.Now()
	select {
	case err := <-w.watch(context.Background(), after):
		if !errors.Is(err, errBeatSilent) {
			t.Fatalf("fired with %v, want errBeatSilent", err)
		}
		if d := time.Since(start); d < after {
			t.Fatalf("fired after %s, before its window of %s", d, after)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a Host that never answered did not fire the watchdog")
	}

	w = newBeatWatchdog(time.Minute)
	fired := w.watch(context.Background(), after)
	stop := time.After(3 * after)
	tick := time.NewTicker(after / 4)
	defer tick.Stop()
	for done := false; !done; {
		select {
		case err := <-fired:
			t.Fatalf("fired while the Host answered every beat: %v", err)
		case <-tick.C:
			w.answered()
		case <-stop:
			done = true
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	fired = newBeatWatchdog(time.Minute).watch(ctx, after)
	cancel()
	select {
	case err := <-fired:
		t.Fatalf("fired after its run ended: %v", err)
	case <-time.After(2 * after):
	}
}

// Silence is measured on the monotonic clock: a step of the system clock (a
// machine with no clock battery setting its time from the network after boot,
// or an operator correcting it) neither rebuilds a healthy run nor holds the
// watchdog off. The step itself cannot be made inside a test, so this pins
// what keeps it out: the run's reference time carries Go's monotonic reading,
// and the last answer is kept relative to it, never as a wall-clock time.
func TestTheBeatWatchdogMeasuresSilenceOnTheMonotonicClock(t *testing.T) {
	w := newBeatWatchdog(time.Minute)
	if !strings.Contains(w.start.String(), " m=") {
		t.Fatalf("the watchdog's start %q has no monotonic reading, so a step of the system clock moves its silence", w.start)
	}
	if got := w.window(); got != beatWatchdogBeats*time.Minute {
		t.Fatalf("window %s, want %d beats of the run's period", got, beatWatchdogBeats)
	}
	time.Sleep(30 * time.Millisecond)
	if s := w.silent(); s < 30*time.Millisecond {
		t.Fatalf("silent %s after 30 ms with no answer", s)
	}
	w.answered()
	if s := w.silent(); s < 0 || s > 20*time.Millisecond {
		t.Fatalf("silent %s right after an answer", s)
	}
}
