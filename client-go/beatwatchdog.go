package main

// beatwatchdog.go: a pairing whose Host has not answered a heartbeat for
// beatWatchdogBeats intervals is rebuilt from its file.
//
// A HOST THAT COMES BACK MUST GET ITS BASTION BACK. Each heartbeat has a
// deadline (hostbeat.go), so a beat can no longer hang for ever. That is not
// enough on its own: a bastion once sat 32 minutes with no connection at all
// after its Host's pod restarted, and only a restart of the service brought it
// back. A run can stay wrong in ways a deadline on one request does not reach:
// a tunnel whose peer state no longer matches the Host that came back, a beat
// loop stuck behind something else that holds the run's beat lock (failover,
// a directive the reply carried), an endpoint list the run holds in memory
// that is no longer the one on disk. A service restart fixes all of these
// because it builds the run again from the pairing's file. The watchdog does
// the same for one pairing, by itself.
//
// HOW. Every beat that gets a complete reply from the Host, whatever its
// status, says so here. A reply of any status means the path works, and a new
// run would reach the same Host and get the same answer, so a 401 or a 500
// never restarts anything. The watchdog runs beside the beat loop, never in
// it, so a beat loop that is itself stuck still gets restarted. When it fires,
// the run returns errBeatSilent; the supervisor (run.go startPairing) records
// that the way it records any run that stopped, and superviseOnce starts the
// pairing again from its file after the shortest pause (pairing_retry.go: a
// run that was up longer than retryResetAfter starts the count again). The
// other pairings on the machine are not touched.
//
// WHY 8 INTERVALS. A tunnel pairing must give path failover (rotate.go) its
// full turn first, because failover keeps the run and only moves the
// endpoint. Counting from the last answered beat, the worst case is: the
// path is declared dead once the last handshake is deadPathAfter (240 s) old,
// failover runs before the next ticked beat (up to one interval, 60 s, later:
// 300 s), probes its candidates (rotateProbeTimeout, 12 s each), and the beat
// that follows has hostBeatTimeout (30 s) to come back: about 342 s with one
// other candidate, which is just under 6 intervals. 8 intervals (8 minutes)
// leaves room for two more beats after failover before anything is rebuilt.
// A pairing with a Host on this machine or in a VM on it (runUnixPairing) has
// no failover and uses the same window: one rule for every pairing, and still
// a quarter of the 32 minutes the stall lasted, against no end at all before.
//
// A Host that stays down gets its pairing rebuilt once per window, each time
// with one line in the log and the machine's events. The rebuild costs
// nothing that is not already dead: the run's lanes and tunnel reach only
// that Host.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// beatInterval is the heartbeat's period (runBeatLoop). A var so a test can
// run the loop and the watchdog fast.
var beatInterval = 60 * time.Second

// beatWatchdogBeats is how many intervals may pass with no answered beat
// before the run is rebuilt. Why 8: the comment at the top of this file.
const beatWatchdogBeats = 8

// beatWatchdogAfter is the watchdog's window for the current beatInterval.
func beatWatchdogAfter() time.Duration { return beatWatchdogBeats * beatInterval }

// errBeatSilent is what a run returns when its watchdog fires.
var errBeatSilent = errors.New("no heartbeat was answered")

// beatWatchdog holds when a run's Host last answered a beat, and the beat
// period the run was started with.
//
// THE CLOCK IS MONOTONIC. The last answer is kept as time since start, and
// start carries Go's monotonic reading, so silence is measured the way the
// timer counts it. A wall-clock time (UnixNano) is moved by any step of the
// system clock: a machine with no battery-backed clock that sets its time from
// the network after boot steps it forward by days, which would read as days
// of silence and rebuild a healthy run; a step backward would read as an answer
// from the future and hold the watchdog off for as long as the step.
//
// THE PERIOD IS READ ONCE. every is beatInterval when the run started; the
// run's beat loop and its watchdog window both use it, so the two never come
// from different readings, and nothing the run leaves running reads the
// variable again.
type beatWatchdog struct {
	every time.Duration
	start time.Time
	last  atomic.Int64 // nanoseconds after start, on the monotonic clock
}

// newBeatWatchdog starts the clock at the run's start, so a run that never
// gets one beat through is rebuilt after one window too.
func newBeatWatchdog(every time.Duration) *beatWatchdog {
	return &beatWatchdog{every: every, start: time.Now()}
}

// window is how long this run may go with no answered beat.
func (w *beatWatchdog) window() time.Duration { return beatWatchdogBeats * w.every }

// answered records a complete reply from the Host.
func (w *beatWatchdog) answered() { w.last.Store(int64(time.Since(w.start))) }

// silent is how long it has been since the last answer (or the start).
func (w *beatWatchdog) silent() time.Duration {
	return time.Since(w.start) - time.Duration(w.last.Load())
}

// watch returns a channel that receives errBeatSilent (wrapped with how long)
// once no beat has been answered for after, and nothing if ctx ends first.
func (w *beatWatchdog) watch(ctx context.Context, after time.Duration) <-chan error {
	out := make(chan error, 1)
	go func() {
		t := time.NewTimer(after)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			silent := w.silent()
			if silent >= after {
				out <- fmt.Errorf("%w for %s, so its tunnel and lanes are being rebuilt", errBeatSilent, silent.Round(time.Second))
				return
			}
			t.Reset(after - silent)
		}
	}()
	return out
}
