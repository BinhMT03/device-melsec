// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

func wantWords(t *testing.T, got []uint16, err error, want ...uint16) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

// REQ-03: the stream is reassembled from 1-byte chunks (spec/02 §6-7).
func TestTransportReassembly(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Frame
		code slmp.DataCode
	}{{"3E binary", F3E, slmp.Binary}, {"3E ascii", F3E, slmp.ASCII}, {"4E binary", F4E, slmp.Binary}, {"4E ascii", F4E, slmp.ASCII}} {
		t.Run(tc.name, func(t *testing.T) {
			d := &fake{serve: script(tc.f, tc.code, true, func(_ int, r slmp.Request) [][]byte {
				return [][]byte{wordsResp(r, 0x1234, 0x5678)}
			})}
			c := New(base(tc.f, tc.code, d))
			got, err := c.ReadWords(d100, 2)
			wantWords(t, got, err, 0x1234, 0x5678)
		})
	}
	t.Run("1E", func(t *testing.T) {
		d := &fake{serve: serve1E(func(_ int, r mc1e.Request) []byte {
			return mc1e.EncodeResponse(r.Cmd, mc1e.AppendWords(nil, []uint16{0x1234, 0x5678}))
		})}
		cfg := Config{Addr: "plc:5000", Frame: F1E, Family: FX3, Timeout: 2 * time.Second, Dial: d.dial}
		got, err := New(cfg).ReadWords(d100, 2)
		wantWords(t, got, err, 0x1234, 0x5678)
	})
}

// REQ-16: a 4E response with another serial is discarded and reading continues (spec/05 §4).
func TestTransportStaleSerialSkipped(t *testing.T) {
	d := &fake{serve: script(F4E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte {
		stale := r.Header
		stale.Serial--
		return [][]byte{slmp.EncodeResponse(stale, slmp.AppendWords(nil, []uint16{0xDEAD}, r.Code)), wordsResp(r, 7)}
	})}
	lg := &logCap{}
	cfg := base(F4E, slmp.Binary, d)
	cfg.Log = lg
	c := New(cfg)
	for i := 0; i < 2; i++ {
		got, err := c.ReadWords(d100, 1)
		wantWords(t, got, err, 7)
	}
	if len(lg.grep("stale serial")) != 2 {
		t.Errorf("stale responses not logged: %q", lg.text())
	}
	if d.dials.Load() != 1 {
		t.Errorf("dials = %d, want 1", d.dials.Load())
	}
}

// spec/05 §3: UDP is one datagram per message; a datagram of the wrong length is dropped and reading continues.
func TestTransportUDPWrongLengthDropped(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		var from net.Addr
		var r slmp.Request
		for { // the session's 0101 first (design §2.6), then the read
			n, f, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r, err = slmp.DecodeRequest(buf[:n]); err != nil {
				return
			}
			if from = f; r.Command != 0x0101 {
				break
			}
			_, _ = pc.WriteTo(slmp.EncodeResponse(r.Header, slmp.AppendTypeName(nil, slmp.TypeName{Name: "R04CPU", Code: 0x0250}, r.Code)), from)
		}
		good := wordsResp(r, 0xABCD)
		for _, dg := range [][]byte{good[:5], good[:len(good)-1], append(append([]byte(nil), good...), 0), good} {
			_, _ = pc.WriteTo(dg, from)
		}
	}()
	c := New(Config{Addr: pc.LocalAddr().String(), Transport: UDP, Frame: F3E, Route: slmp.OwnStation, Timeout: 2 * time.Second})
	got, err := c.ReadWords(d100, 1)
	wantWords(t, got, err, 0xABCD)
}

// REQ-15: dial backoff 1, 2, 4 ... 30 s with a fake clock, ErrBackoff fast-fail, reset after a session.
func TestTransportBackoff(t *testing.T) {
	fail := true
	d := &fake{serve: script(F3E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte { return [][]byte{wordsResp(r, 1)} })}
	var states []bool
	cfg := base(F3E, slmp.Binary, d)
	cfg.BackoffMin, cfg.BackoffMax = time.Second, 30*time.Second
	dials := 0
	cfg.Dial = func(n, a string, to time.Duration) (net.Conn, error) {
		dials++
		if fail {
			return nil, errors.New("refused")
		}
		return d.dial(n, a, to)
	}
	cfg.OnState = func(up bool, _ error) { states = append(states, up) }
	c := New(cfg)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	for i, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
		want *= time.Second
		before := dials
		_, err := c.ReadWords(d100, 1)
		var te *TransportError
		if !errors.As(err, &te) || te.Op != "dial" || errors.Is(err, ErrBackoff) || dials != before+1 {
			t.Fatalf("step %d: err %v, dials %d->%d", i, err, before, dials)
		}
		if c.backoff != want {
			t.Fatalf("step %d: backoff %v, want %v", i, c.backoff, want)
		}
		now = now.Add(want - time.Millisecond)
		if _, err = c.ReadWords(d100, 1); !errors.Is(err, ErrBackoff) || dials != before+1 {
			t.Fatalf("step %d: want fast ErrBackoff without dialling, got %v (dials %d)", i, err, dials)
		}
		now = now.Add(time.Millisecond)
	}
	if len(states) != 7 || states[0] {
		t.Errorf("OnState(false) must fire once per failed dial, got %v", states)
	}
	fail = false
	got, err := c.ReadWords(d100, 1)
	wantWords(t, got, err, 1)
	if c.backoff != 0 {
		t.Errorf("backoff %v after a successful session, want 0", c.backoff)
	}
}

// REQ-33: one deadline covers dial and request.
func TestTransportDeadlineCoversDial(t *testing.T) {
	d := &fake{delay: 100 * time.Millisecond, serve: func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }}
	cfg := base(F3E, slmp.Binary, d)
	cfg.Timeout = 200 * time.Millisecond
	start := time.Now()
	_, err := New(cfg).ReadWords(d100, 1)
	el := time.Since(start)
	var te *TransportError
	if !errors.As(err, &te) || te.Op != "timeout" {
		t.Fatalf("err = %v, want a timeout", err)
	}
	if el < 190*time.Millisecond || el > 270*time.Millisecond {
		t.Errorf("elapsed %v, want ~200ms (dial 100ms + request share one deadline)", el)
	}
}

// REQ-36: 1630/1631 bytes after the subcommand are masked in the trace; other frames are not.
func TestTransportTraceMasksPassword(t *testing.T) {
	const pw = "S3CR3T"
	for _, code := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
		d := &fake{serve: script(F3E, code, false, func(_ int, r slmp.Request) [][]byte {
			return [][]byte{slmp.EncodeResponse(r.Header, nil)}
		})}
		lg := &logCap{}
		cfg := base(F3E, code, d)
		cfg.Log = lg
		c := New(cfg)
		for _, k := range []OpKind{opUnlock, opLock} {
			if err := c.do(&op{kind: k, pw: pw}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.ReadWords(d100, 1); err == nil {
			t.Fatal("the scripted peer answers a read without data; want a decode error")
		}
		sent := lg.grep(" send ")
		if len(sent) != 4 { // 0101 of the session, 1630, 1631, read
			t.Fatalf("code %d: %d send lines", code, len(sent))
		}
		sent = sent[1:]
		stars := 2 + len(pw) // length field + password
		if code == slmp.ASCII {
			stars = 4 + len(pw)
		}
		for _, s := range sent[:2] {
			if strings.Count(s, "**") != stars || strings.Contains(s, "53 33 43 52 33 54") {
				t.Errorf("code %d: password not masked: %s", code, s)
			}
		}
		if strings.Contains(sent[2], "**") {
			t.Errorf("a read must not be masked: %s", sent[2])
		}
		if strings.Contains(lg.text(), "53 33 43 52") {
			t.Errorf("code %d: password bytes in the log", code)
		}
	}
}

// spec/05 §3: after a timeout in the middle of a message even a 4E/TCP connection is dropped.
func TestTransportPartialMessageDropsConn(t *testing.T) {
	var n atomic.Int32 // requests over all connections: the script's own index restarts per connection
	d := &fake{serve: script(F4E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte {
		if n.Add(1) == 1 {
			return [][]byte{wordsResp(r, 1)[:5]}
		}
		return [][]byte{wordsResp(r, 2)}
	})}
	cfg := base(F4E, slmp.Binary, d)
	cfg.Timeout = 100 * time.Millisecond
	c := New(cfg)
	_, err := c.ReadWords(d100, 1)
	var te *TransportError
	if !errors.As(err, &te) || te.Op != "timeout" {
		t.Fatalf("err = %v, want timeout", err)
	}
	got, err := c.ReadWords(d100, 1)
	wantWords(t, got, err, 2)
	if d.dials.Load() != 2 {
		t.Errorf("dials = %d, want 2", d.dials.Load())
	}
}

// A request that fails to write, and a peer that closes, are transport errors; the next command reconnects.
func TestTransportPeerClosed(t *testing.T) {
	d := &fake{}
	d.serve = func(c net.Conn) { _, _ = readReq(c, F3E, slmp.Binary) } // closes after the first request
	c := New(base(F3E, slmp.Binary, d))
	_, err := c.ReadWords(d100, 1)
	var te *TransportError
	if !errors.As(err, &te) || te.Op != "read" {
		t.Fatalf("err = %v, want read error", err)
	}
	d.serve = script(F3E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte { return [][]byte{wordsResp(r, 3)} })
	got, err := c.ReadWords(d100, 1)
	wantWords(t, got, err, 3)
	// a write on a dead connection
	_ = c.conn.Close()
	if _, err = c.ReadWords(d100, 1); !errors.As(err, &te) || te.Op != "write" {
		t.Fatalf("err = %v, want write error", err)
	}
}

// Close(false) closes the connection and is idempotent; the client can be used again.
func TestClientClose(t *testing.T) {
	d := &fake{serve: script(F3E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte { return [][]byte{wordsResp(r, 5)} })}
	c := New(base(F3E, slmp.Binary, d))
	if err := c.Close(true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadWords(d100, 1); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(true); err != nil || c.conn != nil {
		t.Fatalf("close: %v conn %v", err, c.conn)
	}
	if got, err := c.ReadWords(d100, 1); err != nil || got[0] != 5 || d.dials.Load() != 2 {
		t.Fatalf("reuse after close: %v %v dials %d", got, err, d.dials.Load())
	}
}
