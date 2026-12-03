// SPDX-License-Identifier: Apache-2.0

package mc1e

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// Fuzz targets for the 1E codec [docs/design/mc1e-codec.md §4.2, REQ-32]. Seeds are the manual vectors of
// vectors_test.go and the L4 decode cases of bench_test.go. Every target checks that nothing panics; the other
// properties are the ones §4.2 names.

// cn220Write is the V1E-07 request: 03H, CN220 x 40H points, 128 data bytes [FX3-ADP §7.5.6 p.84].
func cn220Write(t testing.TB) []byte {
	data := append(append(hx(t, "4E 61 BC 00"), make([]byte, 120)...), hx(t, "40 01 B9 02")...)
	return append(hx(t, "03 FF 0A 00 DC 00 00 00 4E 43 40 00"), data...)
}

// reqSeeds are the V1E request bytes [FX3-ADP §7.5.x]: the vectors, plus a 4-byte 15H and a 04H (rejected).
func reqSeeds(t testing.TB) [][]byte {
	return [][]byte{
		hx(t, "00 FF 0A 00 64 00 00 00 20 4D 08 00"),                   // V1E-01
		hx(t, "00 FF 0A 00 64 00 00 00 20 4D 0C 00"),                   // V1E-02
		hx(t, "02 FF 0A 00 32 00 00 00 20 4D 0C 00 01 11 01 00 00 01"), // V1E-03
		hx(t, "01 FF 0A 00 00 00 00 00 20 59 01 00"),                   // V1E-04
		hx(t, "01 FF 0A 00 DC 00 00 00 4E 43 40 00"),                   // V1E-05
		hx(t, "03 FF 0A 00 64 00 00 00 20 44 03 00 34 12 76 98 09 01"), // V1E-06
		cn220Write(t),        // V1E-07
		hx(t, "15 FF 0A 00"), // V1E-14
		hx(t, "04 FF 0A 00 64 00 00 00 20 44 01 00"), // subheader 04H, rejected
	}
}

// respSeed is one response with the request it answers: command byte and wire point count (00H = 256).
type respSeed struct {
	cmd, pts byte
	b        []byte
}

func respSeeds(t testing.TB) []respSeed {
	cn220 := append(append(hx(t, "81 00 4E 61 BC 00"), make([]byte, 120)...), hx(t, "40 01 B9 02")...) // V1E-05
	return []respSeed{
		{0x00, 8, hx(t, "80 00 10 10 01 10")},                  // V1E-01 [FX3-ADP §7.3.3 p.62]
		{0x00, 12, hx(t, "80 00 10 10 10 10 10 10")},           // V1E-02 [FX3-ADP §7.5.2 p.72]
		{0x02, 12, hx(t, "82 00")},                             // V1E-03 [FX3-ADP §7.5.3 p.74]
		{0x01, 1, hx(t, "81 00 9D 22")},                        // V1E-04 [FX3-ADP §7.5.5 p.78]
		{0x01, 0x40, cn220},                                    // V1E-05 [FX3-ADP §7.5.5 p.80]
		{0x03, 3, hx(t, "83 00")},                              // V1E-06 [FX3-ADP §7.5.6 p.82]
		{0x03, 0x40, hx(t, "83 00")},                           // V1E-07 [FX3-ADP §7.5.6 p.84]
		{0x00, 1, hx(t, "80 5B 12 00")},                        // V1E-08 layout [FX3-ADP §7.3.2 p.59]
		{0x02, 1, hx(t, "82 5B 12 00")},                        // V1E-08 layout, write
		{0x15, 0, hx(t, "95 00 F3 00")},                        // V1E-14 [FX3-ADP §7.6.3 p.90]
		{0x01, 65, hx(t, "81 57")},                             // L4 log: 57H
		{0x01, 1, hx(t, "81 58")},                              // L4 log: 58H
		{0x01, 1, hx(t, "81 5B 10 00")},                        // L4 log: 5BH 10H
		{0x50, 0, hx(t, "D0 50")},                              // L4 log: unsupported subheader
		{0x50, 0, hx(t, "D4 50")},                              // L4 log: unsupported subheader
		{0x35, 0, hx(t, "B5 50")},                              // L4 log: unsupported subheader
		{0x01, 3, hx(t, "81 00 C8 00 FB 5E 08 00")},            // L4 log: D8000 x 3
		{0x01, 4, append(hx(t, "81 00"), make([]byte, 8)...)},  // L4 log: D0 x 4
		{0x00, 12, append(hx(t, "80 00"), make([]byte, 6)...)}, // L4 log: M100 x 12
		{0x01, 1, hx(t, "81 00 9D")},                           // short OK body
		{0x00, 8, hx(t, "80 00 10")},                           // short OK body
	}
}

// FuzzDecodeRequest: never panics; on success EncodeRequest(decoded) reproduces the input exactly and decoding that
// again gives the same request.
func FuzzDecodeRequest(f *testing.F) {
	for _, s := range reqSeeds(f) {
		f.Add(s)
	}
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

// FuzzDecodeResponse: never panics for any (request, bytes) pair; on success len(b) equals ResponseLen, and the
// response re-encodes to the same bytes when the encoder can express them (OK, and end codes other than 5BH).
func FuzzDecodeResponse(f *testing.F) {
	for _, s := range respSeeds(f) {
		f.Add(s.cmd, s.pts, s.b)
		for i := 0; i < len(s.b); i++ { // truncations
			f.Add(s.cmd, s.pts, s.b[:i])
		}
	}
	f.Fuzz(func(t *testing.T, cmd, pts byte, b []byte) {
		req := Request{Cmd: Command(cmd), Points: points(pts)}
		resp, err := DecodeResponse(req, b)
		if err != nil {
			return
		}
		if n, err := ResponseLen(req, b); err != nil || n != len(b) {
			t.Fatalf("DecodeResponse ok with length %d, ResponseLen = %d, %v", len(b), n, err)
		}
		switch resp.End {
		case EndOK:
			if again := EncodeResponse(req.Cmd, resp.Data); !bytes.Equal(again, b) {
				t.Fatalf("OK round trip changed the bytes\n in:  % X\n out: % X", b, again)
			}
		case EndPLC:
			// 5BH is 4 bytes; the trailing 00H is not checked by the decoder, so no exact re-encoding is required.
		default:
			if again := EncodeErrorResponse(byte(req.Cmd), resp.End, 0); !bytes.Equal(again, b) {
				t.Fatalf("error round trip changed the bytes\n in:  % X\n out: % X", b, again)
			}
		}
	})
}

// FuzzRequestLen: never panics; on success the total length is 12..524 (12 + 2 x 256 for 03H with 256 points is
// the largest), and the result depends only on the first 12 bytes.
func FuzzRequestLen(f *testing.F) {
	for _, s := range reqSeeds(f) {
		f.Add(s)
		if len(s) > hdrLen {
			f.Add(s[:hdrLen])
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		n, err := RequestLen(b)
		if err != nil {
			return
		}
		if n < hdrLen || n > hdrLen+2*256 {
			t.Fatalf("RequestLen = %d outside 12..524", n)
		}
		if len(b) >= hdrLen {
			if n2, err2 := RequestLen(b[:hdrLen]); err2 != nil || n2 != n {
				t.Fatalf("RequestLen of the 12-byte prefix = %d, %v; full input gave %d", n2, err2, n)
			}
		}
	})
}

// FuzzParseAddress: never panics; on success the address written back in the device base (String without the symbol)
// parses to the same DeviceRef; X and Y, which are octal, never accept 8 or 9.
func FuzzParseAddress(f *testing.F) {
	for _, s := range [][2]string{{"X", "17"}, {"X", "18"}, {"Y", "377"}, {"D", "8511"}, {"CN", "200"}, {"M", "8000"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, sym, addr string) {
		r, err := ParseAddress(sym, addr)
		if d, ok := Lookup(sym); ok && d.Octal && strings.ContainsAny(addr, "89") && err == nil {
			t.Fatalf("%s accepted octal address %q", sym, addr)
		}
		if err != nil {
			return
		}
		back, err := ParseAddress(sym, strings.TrimPrefix(r.String(), r.Dev.Sym))
		if err != nil || back != r {
			t.Fatalf("%s %q -> %v -> %+v, %v", sym, addr, r, back, err)
		}
	})
}
