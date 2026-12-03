// SPDX-License-Identifier: Apache-2.0

package slmp

import (
	"bytes"
	"reflect"
	"testing"
)

// Fuzz targets for the codec [docs/design/plc-simulator.md §4.2, REQ-32]. Seeds are the manual vectors of
// vectors_test.go and their truncated and length-corrupted copies. Every target checks that nothing panics; the
// decode -> encode -> decode round trips are checked where §4.2 names them.

// manualRequests returns the 3E and 4E encodings of every body vector plus the literal manual header prefixes.
func manualRequests(t testing.TB) [][]byte {
	var out [][]byte
	for _, v := range bodyVectors {
		for _, h := range []Header{{Frame3E, v.code, 0, OwnStation}, {Frame4E, v.code, 0x1234, OwnStation}} {
			req, err := NewRequest(h, 0x0010, StyleQL, v.body(t))
			if err != nil {
				t.Fatalf("%s: %v", v.name, err)
			}
			wire, err := EncodeRequest(req)
			if err != nil {
				t.Fatalf("%s: %v", v.name, err)
			}
			out = append(out, wire)
		}
	}
	return append(out,
		hx("50 00 00 FF FF 03 00 0C 00 00 00"), []byte("500000FF03FF0000180000"),
		hx("54 00 34 12 00 00"), []byte("540012340000"))
}

// manualResponses returns success and error responses built from the response data of the vectors, the V-E1/V-E2
// error responses and the V-H2 4E serial response.
func manualResponses(t testing.TB) [][]byte {
	var out [][]byte
	for _, v := range bodyVectors {
		if v.resp == nil {
			continue
		}
		for _, h := range []Header{{Frame3E, v.code, 0, OwnStation}, {Frame4E, v.code, 0x1234, OwnStation}} {
			out = append(out, EncodeResponse(h, v.resp))
		}
	}
	hb := Header{Frame3E, Binary, 0, OwnStation}
	ha := Header{Frame3E, ASCII, 0, OwnStation}
	out = append(out,
		EncodeResponse(Header{Frame4E, Binary, 0x1234, OwnStation}, nil),
		EncodeResponse(Header{Frame4E, ASCII, 0x1234, OwnStation}, nil),
		hx("D0 00 00 FF FF 03 00 06 00 00 00 11 22 33 44"),                // V-E2 normal binary length 6 (data filler)
		[]byte("D00000FF03FF00000C0000"+"00000000"),                       // V-E2 normal ASCII length 000CH (data filler)
		hx("D0 00 00 FF FF 03 00 0B 00 51 C0 00 FF FF 03 00 01 04 00 00"), // V-E2 C051H binary
		[]byte("D00000FF03FF00"+"0016"+"C051"+"00FF03FF00"+"04010000"),    // V-E2 C051H ASCII
		EncodeErrorResponse(Request{Header: hb, Command: 0x0401}, 0x0400, OwnStation, nil),
		EncodeErrorResponse(Request{Header: ha, Command: 0x0401}, 0x0400, OwnStation, nil),
	)
	return out
}

// variants returns seed, every proper prefix of it, and copies with the length field set to length-1, length+1 and
// 0xFFFF.
func variants(seed []byte) [][]byte {
	out := [][]byte{seed}
	for i := 0; i < len(seed); i++ {
		out = append(out, clone(seed[:i]))
	}
	f, c, _, err := Sniff(seed)
	if err != nil {
		return out
	}
	off := PrefixLen(f, c) - width(2, c)
	if off < 0 || off+width(2, c) > len(seed) {
		return out
	}
	cur, err := get(seed, off, 2, c)
	if err != nil {
		return out
	}
	for _, v := range []uint32{cur - 1, cur + 1, 0xFFFF} {
		b := append([]byte(nil), seed...)
		copy(b[off:], put(nil, v&0xFFFF, 2, c))
		out = append(out, b)
	}
	return out
}

func addAll(f *testing.F, seeds [][]byte) {
	for _, s := range seeds {
		for _, v := range variants(s) {
			f.Add(v)
		}
	}
}

// FuzzDecodeRequest: never panics; on success EncodeRequest(decoded) reproduces the input exactly (the request header
// has no padding, so ASCII is exact too) and decoding again gives the same request.
func FuzzDecodeRequest(f *testing.F) {
	addAll(f, manualRequests(f))
	f.Fuzz(func(t *testing.T, b []byte) {
		req, err := DecodeRequest(b)
		if err != nil {
			return
		}
		again, err := EncodeRequest(req)
		if err != nil {
			t.Fatalf("EncodeRequest of a decoded request: %v", err)
		}
		if !bytes.Equal(again, b) {
			t.Fatalf("round trip changed the bytes\n in:  % X\n out: % X", b, again)
		}
		req2, err := DecodeRequest(again)
		if err != nil || !reflect.DeepEqual(req, req2) {
			t.Fatalf("second decode differs: %+v, %v", req2, err)
		}
	})
}

// FuzzDecodeResponse: never panics; on success the data (or extra error information) length matches the length
// field; a success response and a full error response re-encode to the same bytes.
func FuzzDecodeResponse(f *testing.F) {
	addAll(f, manualResponses(f))
	f.Fuzz(func(t *testing.T, b []byte) {
		resp, err := DecodeResponse(b)
		if err != nil {
			return
		}
		fr, c, _, err := Sniff(b)
		if err != nil {
			t.Fatalf("DecodeResponse ok but Sniff fails: %v", err)
		}
		pl := PrefixLen(fr, c)
		if resp.Err != nil {
			if resp.EndCode == 0 {
				t.Fatalf("error information with end code 0000H")
			}
			if want := len(b) - pl - width(11, c); len(resp.Err.Extra) != want {
				t.Fatalf("extra length %d, want %d", len(resp.Err.Extra), want)
			}
			req := Request{Header: resp.Header, Command: resp.Err.Command, Subcommand: resp.Err.Subcommand}
			if again := EncodeErrorResponse(req, resp.EndCode, resp.Err.Route, resp.Err.Extra); !bytes.Equal(again, b) {
				t.Fatalf("error response round trip changed the bytes\n in:  % X\n out: % X", b, again)
			}
			return
		}
		if want := len(b) - pl - width(2, c); len(resp.Data) != want {
			t.Fatalf("data length %d, want %d", len(resp.Data), want)
		}
		// A short error body (end code != 0 without room for the error information) has no canonical re-encoding.
		if resp.EndCode == 0 {
			if again := EncodeResponse(resp.Header, resp.Data); !bytes.Equal(again, b) {
				t.Fatalf("success response round trip changed the bytes\n in:  % X\n out: % X", b, again)
			}
		}
	})
}

// FuzzMessageLen: never panics; on success the result is at least PrefixLen and the prefix sniffs.
func FuzzMessageLen(f *testing.F) {
	addAll(f, manualRequests(f))
	addAll(f, manualResponses(f))
	f.Fuzz(func(t *testing.T, b []byte) {
		n, err := MessageLen(b)
		if err != nil {
			return
		}
		fr, c, _, err := Sniff(b)
		if err != nil {
			t.Fatalf("MessageLen ok but Sniff fails: %v", err)
		}
		if pl := PrefixLen(fr, c); n < pl {
			t.Fatalf("MessageLen = %d < PrefixLen %d", n, pl)
		}
	})
}

// FuzzParseDevice: never panics; on success the parsed device re-encodes and parses back to the same device, and
// binary fields re-encode to the consumed bytes exactly (ASCII may differ in padding, so it is not compared).
func FuzzParseDevice(f *testing.F) {
	seeds := [][]byte{
		hx("D2 04 00 90"), hx("D2 04 00 00 90 00"), hx("34 12 00 A0"), hx("34 12 00 00 A0 00"),
		hx("00 00 00 00 9C 00"), hx("64 00 00 90"), []byte("M*000100"), []byte("M***00001234"),
		[]byte("X***0000001F"), []byte("X*00001F"),
	}
	for _, s := range seeds {
		for _, v := range variants(s) {
			for _, sel := range []byte{0, 1, 2, 3} {
				f.Add(v, sel&1 == 1, sel&2 == 2)
			}
		}
	}
	f.Fuzz(func(t *testing.T, b []byte, ascii, iqr bool) {
		c, s := Binary, StyleQL
		if ascii {
			c = ASCII
		}
		if iqr {
			s = StyleIQR
		}
		d, n, err := ParseDevice(b, c, s)
		if err != nil {
			return
		}
		if n <= 0 || n > len(b) {
			t.Fatalf("consumed %d of %d bytes", n, len(b))
		}
		enc, err := AppendDevice(nil, d, c, s)
		if err != nil {
			t.Fatalf("AppendDevice of a parsed device: %v", err)
		}
		if c == Binary && !bytes.Equal(enc, b[:n]) {
			t.Fatalf("binary round trip changed the bytes\n in:  % X\n out: % X", b[:n], enc)
		}
		d2, n2, err := ParseDevice(enc, c, s)
		if err != nil || d2 != d || n2 != len(enc) {
			t.Fatalf("second parse = %v %d %v, want %v %d", d2, n2, err, d, len(enc))
		}
	})
}

// FuzzParseBody: never panics; on success the body re-encodes, and the points it holds are bounded by the input
// (each point takes at least half a byte of request data), so the parser does not allocate more than the input implies.
func FuzzParseBody(f *testing.F) {
	for _, s := range manualRequests(f) {
		r, err := DecodeRequest(s)
		if err != nil {
			continue // truncated prefix seeds from manualRequests do not decode
		}
		for _, v := range variants(r.Data) {
			f.Add(r.Command, r.Subcommand, uint8(r.Code), v)
		}
	}
	f.Fuzz(func(t *testing.T, cmd, sub uint16, code uint8, data []byte) {
		if code > uint8(ASCII) {
			return
		}
		r := Request{Header: Header{Frame3E, DataCode(code), 0, OwnStation}, Command: cmd, Subcommand: sub, Data: data}
		body, style, err := ParseBody(r)
		if err != nil {
			return
		}
		if body.Command() != cmd || body.Subcommand(style) != sub {
			t.Fatalf("body %T has command/subcommand %04X/%04X, want %04X/%04X",
				body, body.Command(), body.Subcommand(style), cmd, sub)
		}
		if n := pointCount(body); n > 2*len(data) {
			t.Fatalf("%T holds %d points from %d bytes of data", body, n, len(data))
		}
		if _, err := body.Append(nil, r.Code, style); err != nil {
			t.Fatalf("Append of a parsed %T: %v", body, err)
		}
	})
}

// pointCount counts the data points a parsed write, random-read or random-write body holds.
func pointCount(b Body) int {
	switch b := b.(type) {
	case BatchWrite:
		return len(b.Words) + len(b.BitVals)
	case RandomRead:
		return len(b.Words) + len(b.DWords)
	case RandomWriteBits:
		return len(b.Points)
	case RandomWriteWords:
		return len(b.Words) + len(b.DWords)
	case RemotePassword:
		return len(b.Password)
	}
	return 0
}
