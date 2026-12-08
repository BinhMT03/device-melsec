// SPDX-License-Identifier: Apache-2.0

package mc1e

import (
	"bytes"
	"strings"
	"testing"
)

// Every byte string below is copied from the manual page named in cite (FX3-ADP = jy997d45801h, PDF page = printed +
// 6; MC = sh080008ab, PDF page = printed + 2), not produced by the encoder. The manual typos of spec/02 §7 (M code
// 20H 40H on p.53/p.66, Y020 = 80H on p.86) are not transcribed.

func hx(t testing.TB, s string) []byte {
	t.Helper()
	var out []byte
	for _, f := range strings.Fields(s) {
		var v byte
		for _, c := range f {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			case c >= 'A' && c <= 'F':
				v |= byte(c-'A') + 10
			default:
				t.Fatalf("bad hex %q", f)
			}
		}
		out = append(out, v)
	}
	return out
}

func ref(t testing.TB, sym, addr string) DeviceRef {
	t.Helper()
	r, err := ParseAddress(sym, addr)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type reqVec struct {
	id, cite  string
	req       Request
	reqBytes  string
	respBytes string // "" = none printed
}

func TestVectorsRequestResponse(t *testing.T) {
	d100 := hx(t, "34 12 76 98 09 01")
	vs := []reqVec{
		{"V1E-01", "FX3-ADP §7.3.3 p.62", Request{ReadBits, OwnPC, 10, ref(t, "M", "100"), 8, nil},
			"00 FF 0A 00 64 00 00 00 20 4D 08 00", "80 00 10 10 01 10"},
		{"V1E-02", "FX3-ADP §7.5.2 p.72", Request{ReadBits, OwnPC, 10, ref(t, "M", "100"), 12, nil},
			"00 FF 0A 00 64 00 00 00 20 4D 0C 00", "80 00 10 10 10 10 10 10"},
		{"V1E-03", "FX3-ADP §7.5.3 p.74", Request{WriteBits, OwnPC, 10, ref(t, "M", "50"), 12, hx(t, "01 11 01 00 00 01")},
			"02 FF 0A 00 32 00 00 00 20 4D 0C 00 01 11 01 00 00 01", "82 00"},
		{"V1E-04", "FX3-ADP §7.5.5 p.78", Request{ReadWords, OwnPC, 10, ref(t, "Y", "000"), 1, nil},
			"01 FF 0A 00 00 00 00 00 20 59 01 00", "81 00 9D 22"},
		{"V1E-06", "FX3-ADP §7.5.6 p.82", Request{WriteWords, OwnPC, 10, ref(t, "D", "100"), 3, d100},
			"03 FF 0A 00 64 00 00 00 20 44 03 00 34 12 76 98 09 01", "83 00"},
		{"V1E-14", "FX3-ADP §7.6.3 p.90", Request{Cmd: ReadModel, PC: OwnPC, Timer: 10}, "15 FF 0A 00", "95 00 F3 00"},
	}
	for _, v := range vs {
		t.Run(v.id, func(t *testing.T) {
			want := hx(t, v.reqBytes)
			got, err := EncodeRequest(v.req)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s: encode = % X, %v; want % X", v.cite, got, err, want)
			}
			dec, err := DecodeRequest(want)
			if err != nil || dec.Cmd != v.req.Cmd || dec.Head != v.req.Head || dec.Points != v.req.Points ||
				dec.Timer != v.req.Timer || !bytes.Equal(dec.Data, v.req.Data) {
				t.Fatalf("%s: decode = %+v, %v", v.cite, dec, err)
			}
			rb := hx(t, v.respBytes)
			n, err := ResponseLen(v.req, rb[:2])
			if err != nil || n != len(rb) {
				t.Fatalf("%s: ResponseLen = %d, %v; want %d", v.cite, n, err, len(rb))
			}
			resp, err := DecodeResponse(v.req, rb)
			if err != nil || resp.Err() != nil || !bytes.Equal(resp.Data, rb[2:]) {
				t.Fatalf("%s: DecodeResponse = %+v, %v", v.cite, resp, err)
			}
			if enc := EncodeResponse(v.req.Cmd, rb[2:]); !bytes.Equal(enc, rb) {
				t.Fatalf("EncodeResponse = % X, want % X", enc, rb)
			}
		})
	}
}

// V1E-05 and V1E-07: CN220 x 40H points; the manual prints only the first and the last counter, the rest is zero here.
func TestVectorCN220(t *testing.T) {
	head, tail := hx(t, "4E 61 BC 00"), hx(t, "40 01 B9 02")
	mid := make([]byte, 120)
	data := append(append(append([]byte{}, head...), mid...), tail...)
	rd := Request{ReadWords, OwnPC, 10, ref(t, "CN", "220"), 0x40, nil}
	want := hx(t, "01 FF 0A 00 DC 00 00 00 4E 43 40 00")
	if got, err := EncodeRequest(rd); err != nil || !bytes.Equal(got, want) { // V1E-05 [FX3-ADP §7.5.5 p.80]
		t.Fatalf("V1E-05 request = % X, %v", got, err)
	}
	resp := EncodeResponse(ReadWords, data)
	if n, _ := ResponseLen(rd, resp[:2]); n != 130 || !bytes.HasPrefix(resp, hx(t, "81 00 4E 61 BC 00")) || !bytes.HasSuffix(resp, tail) {
		t.Fatalf("V1E-05 response framing: len %d", n)
	}
	w, _ := ParseWords(data, 64)
	if v := uint32(w[0]) | uint32(w[1])<<16; v != 12345678 { // 12345678 = 00BC614EH, low word first
		t.Fatalf("first counter %d", v)
	}
	if v := uint32(w[62]) | uint32(w[63])<<16; v != 45678912 { // 45678912 = 02B90140H
		t.Fatalf("last counter %d", v)
	}
	wr := Request{WriteWords, OwnPC, 10, rd.Head, 0x40, data}
	got, err := EncodeRequest(wr) // V1E-07 [FX3-ADP §7.5.6 p.84]
	if err != nil || !bytes.HasPrefix(got, hx(t, "03 FF 0A 00 DC 00 00 00 4E 43 40 00 4E 61 BC 00")) || !bytes.HasSuffix(got, tail) || len(got) != 140 {
		t.Fatalf("V1E-07 request: % X, %v", got, err)
	}
	if r, err := DecodeResponse(wr, hx(t, "83 00")); err != nil || r.Err() != nil {
		t.Fatalf("V1E-07 response: %v", err)
	}
}

func TestVectorErrorLayout(t *testing.T) { // V1E-08 [FX3-ADP §7.3.2 p.59]
	for _, c := range []struct {
		cmd  Command
		wire string
	}{{ReadBits, "80 5B 12 00"}, {WriteBits, "82 5B 12 00"}} {
		want := hx(t, c.wire)
		if got := EncodeErrorResponse(byte(c.cmd), EndPLC, 0x12); !bytes.Equal(got, want) {
			t.Errorf("EncodeErrorResponse = % X, want % X", got, want)
		}
		r, err := DecodeResponse(Request{Cmd: c.cmd, Points: 1}, want)
		if err != nil || r.End != EndPLC || r.Abnormal != 0x12 {
			t.Errorf("decode % X: %+v, %v", want, r, err)
		}
	}
}

func TestVectorHeaderAndDeviceFields(t *testing.T) {
	// V1E-09 [FX3-ADP §7.3.2 p.59; MC §18.2 p.393-394]: subheader, PC FFH, timer 10H = 10 00.
	b, _ := EncodeRequest(Request{Cmd: ReadBits, PC: OwnPC, Timer: 0x10, Head: ref(t, "M", "0"), Points: 1})
	if !bytes.Equal(b[:4], hx(t, "00 FF 10 00")) {
		t.Errorf("header % X", b[:4])
	}
	// V1E-10 [FX3-ADP §7.5.1 p.70; §7.5.4 p.76; MC §18.4 p.398]
	for _, c := range []struct{ sym, addr, wire string }{
		{"D", "100", "64 00 00 00 20 44"}, {"D", "1234", "D2 04 00 00 20 44"}, {"Y", "005", "05 00 00 00 20 59"},
		{"M", "60", "3C 00 00 00 20 4D"}, {"S", "38", "26 00 00 00 20 53"},
	} {
		if got := appendDevice(nil, ref(t, c.sym, c.addr)); !bytes.Equal(got, hx(t, c.wire)) {
			t.Errorf("%s%s = % X, want %s", c.sym, c.addr, got, c.wire)
		}
	}
	if d, _ := Lookup("D"); d.Code != 0x4420 {
		t.Errorf("D code %04X", d.Code)
	}
}

func TestVectorNumbers(t *testing.T) { // V1E-11 [FX3-ADP §7.5.1 p.71, number column]
	for _, c := range []struct {
		sym, addr string
		no        uint32
	}{
		{"X", "377", 0x00FF}, {"X", "17", 0x000F}, {"Y", "177", 0x007F}, {"M", "8000", 0x1F40}, {"D", "8000", 0x1F40},
		{"D", "8511", 0x213F}, {"CN", "200", 0x00C8}, {"TN", "511", 0x01FF}, {"R", "32767", 0x7FFF}, {"S", "4095", 0x0FFF},
	} {
		if got := ref(t, c.sym, c.addr).No; got != c.no {
			t.Errorf("%s%s = %04XH, want %04XH", c.sym, c.addr, got, c.no)
		}
	}
}

func TestVectorValues(t *testing.T) { // V1E-12, V1E-13 [FX3-ADP §7.3.4 p.66-67]
	if got := AppendWords(nil, []uint16{0x56AB, 0x170F}); !bytes.Equal(got, hx(t, "AB 56 0F 17")) { // D350, D351
		t.Errorf("D350/D351 = % X", got)
	}
	if got := AppendWords(nil, []uint16{0xAB12, 0x34CD}); !bytes.Equal(got, hx(t, "12 AB CD 34")) { // M16 x 2 words
		t.Errorf("M16 words = % X", got)
	}
	if got, err := ParseBits(hx(t, "10 10 10"), 5); err != nil || !got[0] || got[1] || !got[2] || got[3] || !got[4] { // M10 x 5
		t.Errorf("M10 bits = %v, %v", got, err)
	}
	// Float32 0.75 = 3F400000H in D0-D1: low word in the lower number [FX3-ADP §7.3.4 p.67].
	w, _ := ParseWords(hx(t, "00 00 40 3F"), 2)
	if w[0] != 0x0000 || w[1] != 0x3F40 {
		t.Errorf("Float32 words %04X %04X", w[0], w[1])
	}
	w, _ = ParseWords([]byte("12AB"), 2) // "12AB" in D2-D3 reads 3231H, 4241H
	if w[0] != 0x3231 || w[1] != 0x4241 {
		t.Errorf("string words %04X %04X", w[0], w[1])
	}
}
