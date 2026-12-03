// SPDX-License-Identifier: Apache-2.0

package blackbox

// Rules S-01..S-05, S-24..S-27 (design §3.3): wire level. Expected results come from the rules table.

import (
	"bytes"
	"reflect"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// S-01: data code differs from the port setting -> no response, request logged (C06FH).
func TestS01_DataCodeMismatchNoReply(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			other := slmp.ASCII
			if v.code == slmp.ASCII {
				other = slmp.Binary
			}
			hd := slmp.Header{Frame: v.frame, Code: other, Route: slmp.OwnStation}
			r := req(t, hd, 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1})
			tc := h.dial(t, false)
			tc.send(r)
			if !tc.silent(300 * time.Millisecond) {
				t.Fatal("TCP: reply to a request in the other data code, want none")
			}
			u := h.dial(t, true)
			u.send(r)
			if !u.silent(300 * time.Millisecond) {
				t.Fatal("UDP: reply to a request in the other data code, want none")
			}
			logged := false
			for _, e := range h.sim.Log() {
				if bytes.Equal(e.Req, r) && e.Resp == nil {
					logged = true
				}
			}
			if !logged {
				t.Fatal("request not logged without a reply")
			}
		})
	}
}

// S-02: 4E to a profile without 4E -> TCP close, UDP drop; unknown subheader -> same.
func TestS02_UnknownSubheaderOrUnservedFrame(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			if v.frame == slmp.Frame3E && !serves(h.prof, slmp.Frame4E) {
				r := req(t, slmp.Header{Frame: slmp.Frame4E, Code: v.code, Serial: 1, Route: slmp.OwnStation},
					0, slmp.StyleQL, slmp.ReadTypeName{})
				tc := h.dial(t, false)
				tc.send(r)
				if _, err := tc.recv(); !closed(err) {
					t.Fatalf("TCP 4E on a 3E-only port: got %v, want the connection closed", err)
				}
				u := h.dial(t, true)
				u.send(r)
				if !u.silent(300 * time.Millisecond) {
					t.Fatal("UDP 4E on a 3E-only port: got a reply, want a drop")
				}
			}
			bad := []byte{0xAB, 0x00, 0, 0, 0, 0, 0, 0}
			if v.code == slmp.ASCII {
				bad = []byte("ZZZZ00000000")
			}
			tc := h.dial(t, false)
			tc.send(bad)
			if _, err := tc.recv(); !closed(err) {
				t.Fatalf("TCP unknown subheader: got %v, want the connection closed", err)
			}
			u := h.dial(t, true)
			u.send(bad)
			if !u.silent(300 * time.Millisecond) {
				t.Fatal("UDP unknown subheader: got a reply, want a drop")
			}
		})
	}
}

// S-03: length field != bytes present (UDP), or body not consumed exactly -> C061H.
func TestS03_LengthOrBodyMismatchC061(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			pad := []byte{0}
			if v.code == slmp.ASCII {
				pad = []byte("00")
			}
			br := slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}
			body := bodyBytes(t, br, v.code, slmp.StyleQL)
			// body not consumed exactly: the length field matches, the data has one extra character/byte
			tc := h.dial(t, false)
			wantEnd(t, tc.call(rawReq(t, v.hdr(0), 0, 0x0401, 0x0000, append(body, pad...))), 0xC061)
			// length field != bytes present: UDP datagram with trailing bytes the length does not cover
			good := req(t, v.hdr(0), 0, slmp.StyleQL, br)
			u := h.dial(t, true)
			u.send(append(good, pad...))
			b, err := u.recv()
			if err != nil {
				t.Fatal(err)
			}
			r, err := slmp.DecodeResponse(b)
			if err != nil {
				t.Fatal(err)
			}
			wantEnd(t, r, 0xC061)
		})
	}
}

// S-04: ASCII text that is not hex -> C050H (device number and write data).
func TestS04_AsciiNotHexC050(t *testing.T) {
	for _, v := range variants(t) {
		if v.code != slmp.ASCII {
			continue
		}
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			rd := req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 9123), Points: 1})
			wantEnd(t, tc.call(rd), 0) // control
			if !bytes.Contains(rd, []byte("009123")) {
				t.Fatal("test setup: device number not found in the ASCII request")
			}
			wantEnd(t, tc.call(bytes.Replace(rd, []byte("009123"), []byte("00912G"), 1)), 0xC050)

			wr := req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchWrite{Head: devRef(t, "D", 100), Words: []uint16{1}})
			if !bytes.HasSuffix(wr, []byte("0001")) {
				t.Fatal("test setup: write data not at the end of the ASCII request")
			}
			bad := append(append([]byte(nil), wr[:len(wr)-4]...), []byte("00G1")...)
			wantEnd(t, tc.call(bad), 0xC050)
		})
	}
}

// S-05: route other than own station -> C05FH.
func TestS05_RouteNotOwnStationC05F(t *testing.T) {
	routes := []slmp.Route{
		{Network: 0x01, Station: 0xFF, ModuleIO: 0x03FF, Multidrop: 0x00},
		{Network: 0x00, Station: 0x01, ModuleIO: 0x03FF, Multidrop: 0x00},
		{Network: 0x00, Station: 0xFF, ModuleIO: 0x0010, Multidrop: 0x00},
	}
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			br := slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL, br)), 0) // control: own station
			for _, rt := range routes {
				hd := v.hdr(0)
				hd.Route = rt
				wantEnd(t, tc.call(req(t, hd, 0, slmp.StyleQL, br)), 0xC05F)
			}
		})
	}
}

// S-24: 4E serial is echoed in normal and error replies; the error layout is the 3E layout with a 4E subheader.
// iqr serves both frames, so one simulator answers both.
func TestS24_FourESerialEchoAndErrorLayout(t *testing.T) {
	for _, code := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
		v := variant{"iqr", code, slmp.Frame4E}
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			br := slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}
			ok := tc.call(req(t, v.hdr(0x1234), 0, slmp.StyleQL, br))
			wantEnd(t, ok, 0)
			if ok.Serial != 0x1234 {
				t.Fatalf("normal reply serial %04XH, want 1234H", ok.Serial)
			}
			bad := slmp.Route{Network: 0x01, Station: 0xFF, ModuleIO: 0x03FF}
			h4 := v.hdr(0x1234)
			h4.Route = bad
			r4 := tc.call(req(t, h4, 0, slmp.StyleQL, br))
			wantEnd(t, r4, 0xC05F)
			if r4.Serial != 0x1234 {
				t.Fatalf("error reply serial %04XH, want 1234H", r4.Serial)
			}
			h3 := slmp.Header{Frame: slmp.Frame3E, Code: v.code, Route: bad}
			r3 := tc.call(req(t, h3, 0, slmp.StyleQL, br))
			wantEnd(t, r3, 0xC05F)
			if r4.Err == nil || r3.Err == nil {
				t.Fatal("error reply without error information")
			}
			if !reflect.DeepEqual(*r4.Err, *r3.Err) {
				t.Fatalf("4E error layout %+v differs from 3E %+v", *r4.Err, *r3.Err)
			}
		})
	}
}

// S-25: error reply fields a-d carry the own-station route.
func TestS25_ErrorReplyCarriesOwnStationRoute(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			hd := v.hdr(0)
			hd.Route = slmp.Route{Network: 0x01, Station: 0xFF, ModuleIO: 0x03FF}
			r := tc.call(req(t, hd, 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}))
			wantEnd(t, r, 0xC05F)
			if r.Err == nil {
				t.Fatal("no error information")
			}
			if r.Err.Route != slmp.OwnStation {
				t.Fatalf("error route %+v, want own station %+v", r.Err.Route, slmp.OwnStation)
			}
			if r.Err.Command != 0x0401 {
				t.Fatalf("error command %04XH, want 0401H", r.Err.Command)
			}
		})
	}
}

// S-26: a TCP connection beyond MaxConns is accepted and closed at once.
func TestS26_ConnectionBeyondMaxConnsClosed(t *testing.T) {
	for _, p := range presets {
		t.Run(p, func(t *testing.T) {
			v := variant{p, slmp.Binary, slmp.Frame3E}
			h := start(t, v)
			read := req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1})
			n := h.prof.MaxConns
			for i := 0; i < n; i++ {
				wantEnd(t, h.dial(t, false).call(read), 0) // each connection is registered once it is served
			}
			extra := h.dial(t, false)
			extra.send(read)
			if _, err := extra.recv(); !closed(err) {
				t.Fatalf("connection %d of %d: got %v, want it closed", n+1, n, err)
			}
		})
	}
}

// S-27: requests on one TCP connection are handled strictly in order (pipelined in one write).
func TestS27_PipelinedRequestsInOrder(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			w1 := req(t, v.hdr(1), 0, slmp.StyleQL, slmp.BatchWrite{Head: devRef(t, "D", 500), Words: []uint16{0x1111}})
			w2 := req(t, v.hdr(2), 0, slmp.StyleQL, slmp.BatchWrite{Head: devRef(t, "D", 500), Words: []uint16{0x2222}})
			rd := req(t, v.hdr(3), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 500), Points: 1})
			tc.send(append(append(append([]byte(nil), w1...), w2...), rd...))
			for i, serial := range []uint16{1, 2, 3} {
				b, err := tc.recv()
				if err != nil {
					t.Fatalf("reply %d: %v", i+1, err)
				}
				r, err := slmp.DecodeResponse(b)
				if err != nil {
					t.Fatal(err)
				}
				wantSerial := serial
				if v.frame == slmp.Frame3E {
					wantSerial = 0
				}
				if r.Serial != wantSerial {
					t.Fatalf("reply %d serial %d, want %d (out of order)", i+1, r.Serial, wantSerial)
				}
				wantEnd(t, r, 0)
				if i == 2 {
					if got := words(t, r.Data, 1, v.code); got[0] != 0x2222 {
						t.Fatalf("read after two writes gave %04XH, want 2222H", got[0])
					}
				}
			}
		})
	}
}
