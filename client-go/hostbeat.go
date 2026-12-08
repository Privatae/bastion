package main

// hostbeat.go: the deadlines on a pairing's requests to its Host.
//
// A HOST THAT RESTARTS MUST NOT STOP THE BEAT. The Host client had no
// deadline anywhere: no dial timeout, no TLS handshake timeout and no limit
// on a heartbeat. When a Host restarts, the connection the client holds can
// go silent rather than close (the far side is gone, nothing answers and
// nothing resets), and a request written into it waits for ever. The beat
// loop calls each beat inline (beatnow.go runBeatLoop), so one such request
// stopped every later beat, and the path failover that runs before each
// ticked beat, until someone restarted the service.
//
// Two bounds, each on the half it can bound without breaking another lane:
//
//   - The CONNECTION half, on the transport: dialling the Host and the TLS
//     handshake each end inside hostDialTimeout, and an idle connection is
//     dropped after hostIdleConnTimeout instead of being reused after the
//     Host behind it has gone. Every request on the client shares these.
//   - The WHOLE heartbeat, from the request to the last byte of the reply,
//     ends inside hostBeatTimeout. Only the beat: the same client fetches
//     documents (contextpull.go) and relays git credentials, whose replies
//     may legitimately take longer, so the transport gets no response
//     deadline of its own.
//
// A beat that runs out closes its connection, and the next beat dials a new
// one. That is the reconnect.

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"
)

var (
	// hostDialTimeout bounds one dial of the Host's lane plus its TLS
	// handshake. Twenty seconds is what the lane's WebSocket dialer already
	// allows its handshake (lanedial.go laneWSDialer).
	hostDialTimeout = 20 * time.Second
	// hostBeatTimeout bounds one heartbeat, request to last byte of reply.
	// Half the beat interval (60 s), so a beat that runs out still leaves the
	// next one its whole slot.
	hostBeatTimeout = 30 * time.Second
)

// hostIdleConnTimeout drops a connection the client has not used for this
// long. net/http's DefaultTransport uses the same value.
const hostIdleConnTimeout = 90 * time.Second

// boundHostTransport puts the connection-half deadlines on a transport that
// reaches a Host, and returns it.
func boundHostTransport(t *http.Transport) *http.Transport {
	if dial := t.DialContext; dial != nil {
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, hostDialTimeout)
			defer cancel()
			return dial(ctx, network, addr)
		}
	}
	if dial := t.DialTLSContext; dial != nil {
		t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, hostDialTimeout)
			defer cancel()
			return dial(ctx, network, addr)
		}
	}
	t.TLSHandshakeTimeout = hostDialTimeout
	t.IdleConnTimeout = hostIdleConnTimeout
	return t
}

// postBeat sends one heartbeat and reads the reply, all inside
// hostBeatTimeout. ok is false when no complete reply arrived: the request
// failed, ran out of time, or the reply was past its bound (lane_bounds.go).
func postBeat(ctx context.Context, c *http.Client, url, bearer, payload string) (body []byte, status int, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, hostBeatTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(payload))
	if err != nil {
		return nil, 0, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, false
	}
	defer resp.Body.Close()
	body, ok = readHeartbeatReply(resp)
	if !ok {
		return nil, 0, false
	}
	return body, resp.StatusCode, true
}
