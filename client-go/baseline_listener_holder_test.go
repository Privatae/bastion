package main

import (
	"os"
	"testing"
	"time"
)

// A listener finding names the account and the program holding the port, so
// a person does not have to find the process on another row. Driven through
// deltaCollectLive, the function every pass builds its live entries with,
// with the socket table standing in and this test's own process as the holder.
func TestALiveListenerCarriesItsHoldersUserAndProgram(t *testing.T) {
	self := os.Getpid()
	wantUser, wantExe := procUser(self), procExe(self)
	if wantUser == "" && wantExe == "" {
		t.Skip("this platform cannot read a process's user or program")
	}
	s := sock("tcp", "127.0.0.1", 18089, "tester", self)
	oL, oI := deltaListenerReader, deltaIdentityReader
	deltaListenerReader = func() ([]listenSocket, bool, string) { return []listenSocket{s}, true, "" }
	deltaIdentityReader = func() identityScanReport { return identityScanReport{} }
	t.Cleanup(func() { deltaListenerReader, deltaIdentityReader = oL, oI })

	live, _, _, _, _ := deltaCollectLive(func(string) (string, string) { return "", "" })
	var got *baselineEntry
	for i := range live {
		if live[i].Entry.Kind == "listener" {
			got = &live[i].Entry
		}
	}
	if got == nil {
		t.Fatal("the listener did not reach the live entries")
	}
	if got.User != wantUser || got.Exe != wantExe {
		t.Fatalf("the listener row reads user=%q exe=%q, want user=%q exe=%q", got.User, got.Exe, wantUser, wantExe)
	}
	// The fingerprint is the bind point and the holder's name, as before: an
	// accounting taken by an older bastion still matches this listener.
	if want := baselineEntryOfListener(s).FP; got.FP != want {
		t.Fatalf("the holder's user and program changed the fingerprint: %s, want %s", got.FP, want)
	}
}

func TestListenerWithHolderReadsTheFirstPidThatAnswers(t *testing.T) {
	e := baselineEntryOfListener(sock("tcp", "0.0.0.0", 4444, "nc", 7))
	user := map[int]string{8: "nobody"}
	exe := map[int]string{8: "/usr/bin/nc.openbsd"}
	got := listenerWithHolder(e, []int{7, 8}, func(p int) string { return user[p] }, func(p int) string { return exe[p] })
	if got.User != "nobody" || got.Exe != "/usr/bin/nc.openbsd" {
		t.Fatalf("got user=%q exe=%q", got.User, got.Exe)
	}
	if got.FP != e.FP || got.ArgvShape != e.ArgvShape || got.Unit != e.Unit {
		t.Fatalf("the holder changed what identifies the listener: %+v vs %+v", got, e)
	}
	if none := listenerWithHolder(e, nil, func(int) string { return "x" }, func(int) string { return "y" }); none.User != "" || none.Exe != "" {
		t.Fatalf("a listener with no pid must not be given a holder: %+v", none)
	}
}

// A packaged program holding a new port says nothing about the port: the
// listener keeps its tier now that it carries the program's path.
func TestAListenerHeldByAPackagedProgramIsNotLowered(t *testing.T) {
	e := listenerWithHolder(baselineEntryOfListener(sock("tcp", "0.0.0.0", 4444, "python3", 300)), []int{300},
		func(int) string { return "nobody" }, func(int) string { return "/usr/bin/python3" })
	proc := procEntry("aaaa", "root", "svc", "thing")
	proc.Exe = "/usr/bin/python3"
	evs := []deltaEvent{
		{Kind: deltaProcNew, FP: "p", PIDs: []int{301}, Entry: proc},
		{Kind: deltaListenerNew, FP: e.FP, PIDs: []int{300}, Entry: e},
	}
	n := deltaNoise{Self: 1, Parents: map[int]int{300: 2, 301: 2}, Sockets: true,
		Packaged: func(paths []string) map[string]string { return map[string]string{"/usr/bin/python3": "python3"} }}
	findings, _ := deltaFilter(evs, n, freshState(t), time.Now())
	for _, f := range findings {
		if f.Kind == deltaListenerNew && f.Tier == tierKnown {
			t.Fatalf("a new port held by a packaged interpreter was lowered: %+v", f)
		}
	}
}
