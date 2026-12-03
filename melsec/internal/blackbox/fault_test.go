// SPDX-License-Identifier: Apache-2.0

package blackbox

// Fault injection (design §3.1 Fault, §4.4): delay, drop, close, garbage, truncation, forced end code, stale serial.

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// fault runs a simulator whose hook answers fault(n) for the n-th request (1-based); n is the call count.
func fault(f func(n int32) plcsim.Fault) func(*plcsim.Options) {
	var n atomic.Int32
	return func(o *plcsim.Options) {
		o.OnRequest = func(r slmp.Request) plcsim.Fault { return f(n.Add(1)) }
	}
}

func readFor(t *testing.T, v variant) []byte {
	return req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1})
}

// Delay: the reply comes after the client's deadline -> client timeout.
func TestFaultDelayClientTimeout(t *testing.T) {
	for _, p := range presets {
		for _, udp := range []bool{false, true} {
			v := variant{p, slmp.Binary, slmp.Frame3E}
			t.Run(v.String()+map[bool]string{false: "/tcp", true: "/udp"}[udp], func(t *testing.T) {
				h := start(t, v, fault(func(int32) plcsim.Fault { return plcsim.Fault{Delay: 1500 * time.Millisecond} }))
				c := h.dial(t, udp)
				c.to = 200 * time.Millisecond
				_, err := c.do(readFor(t, v))
				if !isTimeout(err) {
					t.Fatalf("got %v, want a client timeout", err)
				}
			})
		}
	}
}

// Drop: no reply (client silent); the next request on the same connection is answered.
func TestFaultDropNoReplyThenRecovers(t *testing.T) {
	for _, p := range presets {
		for _, udp := range []bool{false, true} {
			v := variant{p, slmp.Binary, slmp.Frame3E}
			t.Run(v.String()+map[bool]string{false: "/tcp", true: "/udp"}[udp], func(t *testing.T) {
				h := start(t, v, fault(func(n int32) plcsim.Fault {
					return plcsim.Fault{Drop: n == 1}
				}))
				c := h.dial(t, udp)
				c.send(readFor(t, v))
				if !c.silent(300 * time.Millisecond) {
					t.Fatal("reply to a dropped request")
				}
				wantEnd(t, c.call(readFor(t, v)), 0)
			})
		}
	}
}

// Close: TCP connection closed by the simulator (client sees EOF); UDP: nothing is sent back.
func TestFaultClose(t *testing.T) {
	for _, p := range presets {
		v := variant{p, slmp.Binary, slmp.Frame3E}
		t.Run(v.String()+"/tcp", func(t *testing.T) {
			h := start(t, v, fault(func(int32) plcsim.Fault { return plcsim.Fault{Close: true} }))
			c := h.dial(t, false)
			c.send(readFor(t, v))
			if _, err := c.recv(); !closed(err) {
				t.Fatalf("got %v, want the connection closed", err)
			}
		})
		t.Run(v.String()+"/udp", func(t *testing.T) {
			h := start(t, v, fault(func(int32) plcsim.Fault { return plcsim.Fault{Close: true} }))
			c := h.dial(t, true)
			c.send(readFor(t, v))
			if !c.silent(300 * time.Millisecond) {
				t.Fatal("reply to a request whose connection was closed")
			}
		})
	}
}

// Garbage bytes in place of the reply: the client fails to decode (no reply is accepted as valid).
func TestFaultGarbageReplyRejected(t *testing.T) {
	garbage := []byte{0x12, 0x34, 0x56, 0x78, 0x9A}
	for _, v := range variants(t) {
		for _, udp := range []bool{false, true} {
			t.Run(v.String()+map[bool]string{false: "/tcp", true: "/udp"}[udp], func(t *testing.T) {
				h := start(t, v, fault(func(int32) plcsim.Fault { return plcsim.Fault{Raw: garbage} }))
				c := h.dial(t, udp)
				c.to = 500 * time.Millisecond
				if _, err := c.do(readFor(t, v)); err == nil {
					t.Fatal("garbage reply decoded as valid")
				}
			})
		}
	}
}

// Truncated reply: TCP waits for the rest of the message (timeout); UDP datagram fails the length check.
func TestFaultTruncatedReply(t *testing.T) {
	for _, v := range variants(t) {
		data := []byte{1, 0}
		if v.code == slmp.ASCII {
			data = []byte("0001")
		}
		full := slmp.EncodeResponse(slmp.Header{Frame: v.frame, Code: v.code, Route: slmp.OwnStation}, data)
		for _, udp := range []bool{false, true} {
			t.Run(v.String()+map[bool]string{false: "/tcp", true: "/udp"}[udp], func(t *testing.T) {
				cut := full[:len(full)-2]
				h := start(t, v, fault(func(int32) plcsim.Fault { return plcsim.Fault{Raw: cut} }))
				c := h.dial(t, udp)
				c.to = 300 * time.Millisecond
				if _, err := c.do(readFor(t, v)); err == nil {
					t.Fatal("truncated reply decoded as complete")
				}
			})
		}
	}
}

// Forced end code: the client sees the code and the error information.
func TestFaultForcedEndCode(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v, fault(func(int32) plcsim.Fault { return plcsim.Fault{EndCode: 0xC05B} }))
			c := h.dial(t, false)
			r := c.call(readFor(t, v))
			wantEnd(t, r, 0xC05B)
			if r.Err == nil {
				t.Fatal("forced error reply without error information")
			}
		})
	}
}

// Stale reply: a 4E reply that replays serial 1 for request serial 2 is detected by the serial check.
func TestFaultStaleSerialDetected(t *testing.T) {
	v := variant{"iqr", slmp.Binary, slmp.Frame4E}
	stale := slmp.EncodeResponse(slmp.Header{Frame: slmp.Frame4E, Code: slmp.Binary, Serial: 1, Route: slmp.OwnStation}, []byte{0, 0})
	h := start(t, v, fault(func(n int32) plcsim.Fault {
		if n == 2 {
			return plcsim.Fault{Raw: stale}
		}
		return plcsim.Fault{}
	}))
	c := h.dial(t, false)
	wantEnd(t, c.call(req(t, v.hdr(1), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1})), 0)
	r := c.call(req(t, v.hdr(2), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}))
	if r.Serial == 2 {
		t.Fatal("stale reply (serial 1) for request serial 2 not detected")
	}
	if r.Serial != 1 {
		t.Fatalf("replayed reply serial %d, want 1", r.Serial)
	}
}

func isTimeout(err error) bool {
	type timeouter interface{ Timeout() bool }
	te, ok := err.(timeouter)
	return ok && te.Timeout()
}
