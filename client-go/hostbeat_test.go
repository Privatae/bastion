package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func shortHostDeadlines(t *testing.T) {
	t.Helper()
	oD, oB := hostDialTimeout, hostBeatTimeout
	hostDialTimeout, hostBeatTimeout = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { hostDialTimeout, hostBeatTimeout = oD, oB })
}

// A Host that accepts the heartbeat and never answers (it went away with the
// connection still open) ends the beat inside its deadline, and the next beat
// reaches the Host that came back.
func TestABeatToAHostThatNeverAnswersEndsAndTheNextOneGetsThrough(t *testing.T) {
	shortHostDeadlines(t)
	var calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	c := &http.Client{Transport: boundHostTransport(&http.Transport{})}

	done := make(chan bool, 1)
	go func() {
		_, _, ok := postBeat(context.Background(), c, srv.URL, "b", "{}")
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("a beat with no reply reported a reply")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a beat to a Host that never answers did not end; every later beat waits behind it")
	}
	body, status, ok := postBeat(context.Background(), c, srv.URL, "b", "{}")
	if !ok || status != 200 || string(body) != `{"ok":true}` {
		t.Fatalf("the next beat did not get through: ok=%v status=%d body=%q", ok, status, body)
	}
}

// A Host lane that accepts the connection and never does the TLS handshake
// ends the request inside the dial deadline, even with no deadline on the
// request itself (the git-credential relay sends one with none).
func TestALaneDialToAHostThatNeverHandshakesEnds(t *testing.T) {
	shortHostDeadlines(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, c) // accepted, never answered
		}
	}()
	dialHost := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	c := &http.Client{Transport: laneHTTPTransport(dialHost, &tls.Config{ServerName: "host.example"})}
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "https://host.example:8443/x", nil)
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a Host that never handshook answered")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a dial to a Host that never handshakes did not end")
	}
}
