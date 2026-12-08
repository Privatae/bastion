//go:build !windows

// Uses setupBox / writePairingState / signTerms / grantTerms / tAnchor /
// tMember / testApproval from anchor_test.go and hostops_test.go, which are
// unix-only — hence the tag above.

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// mgmtReply is everything one job sent back, frame by frame as the Host reads it.
type mgmtReply struct {
	errOut  string
	code    int
	refusal *mgmtRefusal // the 'N' frame, or nil when none came
}

func driveOpFrames(t *testing.T, self, op string, args []string) mgmtReply {
	t.Helper()
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		handleMgmtConnFor(ws, self, "", "", "")
	}))
	defer srv.Close()
	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	job, _ := json.Marshal(mgmtJob{Op: op, Args: args, Approval: testApproval(t, op, args)})
	if err := c.WriteMessage(websocket.BinaryMessage, append([]byte("C"), job...)); err != nil {
		t.Fatalf("write: %v", err)
	}
	var r mgmtReply
	for {
		_, data, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		switch data[0] {
		case 'R':
			r.errOut += string(data[1:])
		case 'N':
			if r.refusal != nil {
				t.Fatal("two refusal markers on one job")
			}
			r.refusal = &mgmtRefusal{}
			if err := json.Unmarshal(data[1:], r.refusal); err != nil {
				t.Fatalf("the refusal marker is not JSON: %q", data[1:])
			}
		case 'X':
			code, err := strconv.Atoi(string(data[1:]))
			if err != nil {
				t.Fatalf("exit frame %q", data[1:])
			}
			r.code = code
			return r
		}
	}
}

// A refusal this machine makes before anything runs carries the marker the
// Host reads instead of the words: refused_by machine, the gate's code, and
// not_run. A Host can then hand a one-time approval back.
func TestAMachineRefusalCarriesAStructuredMarker(t *testing.T) {
	priv := setupBox(t)
	writePairingState(t, tMember, pairingPending)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	terms, sig := signTerms(t, priv, grantTerms(tMember, []string{"observe"}, future))
	if r := driveOpFrames(t, tAnchor, "pairing_grant_sync", []string{terms, sig}); r.code != 0 {
		t.Fatalf("grant: %d %s", r.code, r.errOut)
	}

	cases := []struct {
		self, op string
		args     []string
		reason   string
	}{
		{tMember, "dcn_list", []string{"1", "{}"}, mgmtRefusedCaps}, // outside the member's grant
		{tMember, "pairing_list", nil, mgmtRefusedAnchorOnly},       // only the anchor's pairing
		{tAnchor, "no_such_op_anywhere", nil, ""},                   // refused at a gate; which one is the caps table's call
	}
	for _, c := range cases {
		r := driveOpFrames(t, c.self, c.op, c.args)
		if r.code != 126 {
			t.Fatalf("%s: want a refusal, got exit %d %s", c.op, r.code, r.errOut)
		}
		if r.refusal == nil {
			t.Fatalf("%s: refused with no marker; the Host can only read the words %q", c.op, r.errOut)
		}
		if r.refusal.RefusedBy != "machine" || !r.refusal.NotRun {
			t.Fatalf("%s: marker %+v, want refused_by machine and not_run", c.op, *r.refusal)
		}
		if c.reason != "" && r.refusal.Reason != c.reason {
			t.Fatalf("%s: reason %q, want %q", c.op, r.refusal.Reason, c.reason)
		}
		if r.refusal.Reason == "" || r.refusal.Reason == mgmtRefusedHandler {
			t.Fatalf("%s: a gate refusal named reason %q", c.op, r.refusal.Reason)
		}
	}

	// An op that ran carries no marker, whatever its exit.
	if r := driveOpFrames(t, tMember, "uptime", nil); r.code == 126 || r.refusal != nil {
		t.Fatalf("an op that ran was refused or marked: exit %d %+v %s", r.code, r.refusal, r.errOut)
	}
}

// A refusal from inside a handler is marked as the machine's, but never
// not_run: the handler may have acted before it refused.
func TestAHandlersOwnRefusalIsNeverMarkedNotRun(t *testing.T) {
	var got mgmtRefusal
	if err := json.Unmarshal(mgmtRefusalFrame(mgmtRefusedHandler, false), &got); err != nil {
		t.Fatal(err)
	}
	if got.RefusedBy != "machine" || got.NotRun || got.Reason != "handler" {
		t.Fatalf("handler marker: %+v", got)
	}
	// refuseMgmt (the handlers' call) must send exactly that.
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		refuseMgmt(ws, "op_apply refused: a stand-in reason")
	}))
	defer srv.Close()
	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var marked bool
	for {
		_, data, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if data[0] == 'N' {
			marked = true
			var m mgmtRefusal
			_ = json.Unmarshal(data[1:], &m)
			if m.RefusedBy != "machine" || m.NotRun || m.Reason != mgmtRefusedHandler {
				t.Fatalf("a handler's refusal was marked %+v", m)
			}
		}
		if data[0] == 'X' {
			if !marked {
				t.Fatal("a handler's refusal carried no marker")
			}
			return
		}
	}
}
