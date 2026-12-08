// SPDX-License-Identifier: Apache-2.0

package slmp

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// Every byte string below is copied from the manual figure named in cite (SLMP = sh080956engn, FX5 = sh082625engk),
// not produced by the encoder. Binary vectors are hex, ASCII vectors plain text.

func hx(s string) []byte {
	var out []byte
	for _, f := range strings.Fields(s) {
		for i := 0; i < len(f); i += 2 {
			out = append(out, byte(unhex(f[i])<<4|unhex(f[i+1]))) //nolint:gosec // G115: test helper, two hex digits
		}
	}
	return out
}

func mustDev(t testing.TB, sym string, no uint32) DeviceRef {
	t.Helper()
	d, ok := Lookup(sym)
	if !ok {
		t.Fatalf("no device %s", sym)
	}
	return DeviceRef{d, no}
}

type bodyVec struct {
	name, cite string
	code       DataCode
	cmd, sub   uint16
	data       []byte // request data after the subcommand
	body       func(testing.TB) Body
	resp       []byte // response data, nil = none printed
	respCheck  func(*testing.T, []byte, DataCode)
}

func bits(want ...bool) func(*testing.T, []byte, DataCode) {
	return func(t *testing.T, b []byte, c DataCode) {
		got, err := ParseBits(b, len(want), c)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("ParseBits = %v, %v; want %v", got, err, want)
		}
		if enc := AppendBits(nil, want, c); !bytes.Equal(enc, b) {
			t.Errorf("AppendBits = % X, want % X", enc, b)
		}
	}
}

func words(want ...uint16) func(*testing.T, []byte, DataCode) {
	return func(t *testing.T, b []byte, c DataCode) {
		got, err := ParseWords(b, len(want), c)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("ParseWords = %v, %v; want %v", got, err, want)
		}
		if enc := AppendWords(nil, want, c); !bytes.Equal(enc, b) {
			t.Errorf("AppendWords = % X, want % X", enc, b)
		}
	}
}

func rrRead(w []uint16, d []uint32) func(*testing.T, []byte, DataCode) {
	return func(t *testing.T, b []byte, c DataCode) {
		gw, gd, err := ParseRandomRead(b, len(w), len(d), c)
		if err != nil || !reflect.DeepEqual(gw, w) || !reflect.DeepEqual(gd, d) {
			t.Errorf("ParseRandomRead = %v %v %v; want %v %v", gw, gd, err, w, d)
		}
	}
}

func batchRead(sym string, no uint32, pts uint16, bit bool) func(testing.TB) Body {
	return func(t testing.TB) Body { return BatchRead{mustDev(t, sym, no), pts, bit} }
}

func randomRead(t testing.TB) Body {
	return RandomRead{
		Words:  []DeviceRef{mustDev(t, "D", 0), mustDev(t, "TN", 0), mustDev(t, "M", 100), mustDev(t, "X", 0x20)},
		DWords: []DeviceRef{mustDev(t, "D", 1500), mustDev(t, "Y", 0x160), mustDev(t, "M", 1111)},
	}
}

func randomWriteWords(t testing.TB) Body {
	return RandomWriteWords{
		Words: []WordPoint{{mustDev(t, "D", 0), 0x0550}, {mustDev(t, "D", 1), 0x0575},
			{mustDev(t, "M", 100), 0x0540}, {mustDev(t, "X", 0x20), 0x0583}},
		DWords: []DWordPoint{{mustDev(t, "D", 1500), 0x04391202}, {mustDev(t, "Y", 0x160), 0x23752607},
			{mustDev(t, "M", 1111), 0x04250475}},
	}
}

func randomWriteBits(t testing.TB) Body {
	return RandomWriteBits{[]BitPoint{{mustDev(t, "M", 50), false}, {mustDev(t, "Y", 0x2F), true}}}
}

func pw(lock bool) func(testing.TB) Body {
	return func(testing.TB) Body { return RemotePassword{lock, "abcdefghijklmnopqrstuvwxyz"} }
}

const alpha = "abcdefghijklmnopqrstuvwxyz"

var bodyVectors = []bodyVec{
	// 0401 [SLMP §5.2 p.48-50] (spec/03 §3)
	{"V-R1 M100-107 bit ASCII", "SLMP §5.2 p.48", ASCII, 0x0401, 0x0001, []byte("M*0001000008"),
		batchRead("M", 100, 8, true), []byte("00010011"), bits(false, false, false, true, false, false, true, true)},
	{"V-R1 M100-107 bit binary", "SLMP §5.2 p.48", Binary, 0x0401, 0x0001, hx("64 00 00 90 08 00"),
		batchRead("M", 100, 8, true), hx("00 01 00 11"), bits(false, false, false, true, false, false, true, true)},
	{"V-R2 M100-131 word ASCII", "SLMP §5.2 p.49", ASCII, 0x0401, 0x0000, []byte("M*0001000002"),
		batchRead("M", 100, 2, false), []byte("12340002"), words(0x1234, 0x0002)},
	{"V-R2 M100-131 word binary", "SLMP §5.2 p.49", Binary, 0x0401, 0x0000, hx("64 00 00 90 02 00"),
		batchRead("M", 100, 2, false), hx("34 12 02 00"), words(0x1234, 0x0002)},
	{"V-R3 T100-102 TN ASCII", "SLMP §5.2 p.50", ASCII, 0x0401, 0x0000, []byte("TN0001000003"),
		batchRead("TN", 100, 3, false), []byte("123400021DEF"), words(0x1234, 2, 0x1DEF)},
	{"V-R3 T100-102 TN binary", "SLMP §5.2 p.50", Binary, 0x0401, 0x0000, hx("64 00 00 C2 03 00"),
		batchRead("TN", 100, 3, false), hx("34 12 02 00 EF 1D"), words(0x1234, 2, 0x1DEF)},
	// 1401 [SLMP §5.2 p.52-53]
	{"V-W1 M100-107 bit ASCII", "SLMP §5.2 p.52", ASCII, 0x1401, 0x0001, []byte("M*000100000811001100"),
		func(t testing.TB) Body {
			return BatchWrite{mustDev(t, "M", 100), true, []bool{true, true, false, false, true, true, false, false}, nil}
		}, nil, nil},
	{"V-W1 M100-107 bit binary", "SLMP §5.2 p.52", Binary, 0x1401, 0x0001, hx("64 00 00 90 08 00 11 00 11 00"),
		func(t testing.TB) Body {
			return BatchWrite{mustDev(t, "M", 100), true, []bool{true, true, false, false, true, true, false, false}, nil}
		}, nil, nil},
	{"V-W3 M100-131 word ASCII", "SLMP §5.2 p.53", ASCII, 0x1401, 0x0000, []byte("M*0001000002" + "2347AB96"),
		func(t testing.TB) Body { return BatchWrite{mustDev(t, "M", 100), false, nil, []uint16{0x2347, 0xAB96}} }, nil, nil},
	{"V-W3 M100-131 word binary", "SLMP §5.2 p.53", Binary, 0x1401, 0x0000, hx("64 00 00 90 02 00 47 23 96 AB"),
		func(t testing.TB) Body { return BatchWrite{mustDev(t, "M", 100), false, nil, []uint16{0x2347, 0xAB96}} }, nil, nil},
	{"V-W2 D100-102 word ASCII", "SLMP §5.2 p.53", ASCII, 0x1401, 0x0000, []byte("D*0001000003" + "199512021130"),
		func(t testing.TB) Body {
			return BatchWrite{mustDev(t, "D", 100), false, nil, []uint16{0x1995, 0x1202, 0x1130}}
		}, nil, nil},
	{"V-W2 D100-102 word binary", "SLMP §5.2 p.53", Binary, 0x1401, 0x0000, hx("64 00 00 A8 03 00 95 19 02 12 30 11"),
		func(t testing.TB) Body {
			return BatchWrite{mustDev(t, "D", 100), false, nil, []uint16{0x1995, 0x1202, 0x1130}}
		}, nil, nil},
	// 0403 [SLMP §5.2 p.56-57] (gap G-E)
	{"V-RR1 ASCII", "SLMP §5.2 p.56", ASCII, 0x0403, 0x0000,
		[]byte("0403" + "D*000000" + "TN000000" + "M*000100" + "X*000020" + "D*001500" + "Y*000160" + "M*001111"),
		randomRead, []byte("1995" + "1202" + "2030" + "4849" + "4C544F4E" + "C3DEB9AF" + "BADDBCB7"),
		rrRead([]uint16{0x1995, 0x1202, 0x2030, 0x4849}, []uint32{0x4C544F4E, 0xC3DEB9AF, 0xBADDBCB7})},
	{"V-RR2 binary", "SLMP §5.2 p.57", Binary, 0x0403, 0x0000,
		hx("04 03 00 00 00 A8 00 00 00 C2 64 00 00 90 20 00 00 9C DC 05 00 A8 60 01 00 9D 57 04 00 90"),
		randomRead, hx("95 19 02 12 30 20 49 48 4E 4F 54 4C AF B9 DE C3 B7 BC DD BA"),
		rrRead([]uint16{0x1995, 0x1202, 0x2030, 0x4849}, []uint32{0x4C544F4E, 0xC3DEB9AF, 0xBADDBCB7})},
	// 1402 [SLMP §5.2 p.60-62] (gap G-E)
	{"V-RW1 bit ASCII", "SLMP §5.2 p.60", ASCII, 0x1402, 0x0001, []byte("02" + "M*000050" + "00" + "Y*00002F" + "01"),
		randomWriteBits, nil, nil},
	{"V-RW2 bit binary", "SLMP §5.2 p.60", Binary, 0x1402, 0x0001, hx("02 32 00 00 90 00 2F 00 00 9D 01"),
		randomWriteBits, nil, nil},
	{"V-RW3 word ASCII", "SLMP §5.2 p.61", ASCII, 0x1402, 0x0000,
		[]byte("0403" + "D*000000" + "0550" + "D*000001" + "0575" + "M*000100" + "0540" + "X*000020" + "0583" +
			"D*001500" + "04391202" + "Y*000160" + "23752607" + "M*001111" + "04250475"),
		randomWriteWords, nil, nil},
	{"V-RW4 word binary", "SLMP §5.2 p.62", Binary, 0x1402, 0x0000,
		hx("04 03 00 00 00 A8 50 05 01 00 00 A8 75 05 64 00 00 90 40 05 20 00 00 9C 83 05 " +
			"DC 05 00 A8 02 12 39 04 60 01 00 9D 07 26 75 23 57 04 00 90 75 04 25 04"),
		randomWriteWords, nil, nil},
	// 0101 [SLMP p.141]: only the command part is printed; the model code is 0263H (Q02UCPU)
	{"V-T1 ASCII", "SLMP p.141", ASCII, 0x0101, 0x0000, nil,
		func(testing.TB) Body { return ReadTypeName{} }, []byte("Q02UCPU         0263"), nil},
	{"V-T2 binary", "SLMP p.141", Binary, 0x0101, 0x0000, nil,
		func(testing.TB) Body { return ReadTypeName{} }, append([]byte("Q02UCPU         "), 0x63, 0x02), nil},
	// 1631 / 1630 [SLMP §5.7 p.143-146]: password length 001AH = 26
	{"V-P1 lock ASCII", "SLMP §5.7 p.143", ASCII, 0x1631, 0x0000, []byte("001A" + alpha), pw(true), nil, nil},
	{"V-P2 lock binary", "SLMP §5.7 p.144", Binary, 0x1631, 0x0000, append(hx("1A 00"), alpha...), pw(true), nil, nil},
	{"V-P3 unlock ASCII", "SLMP §5.7 p.145", ASCII, 0x1630, 0x0000, []byte("001A" + alpha), pw(false), nil, nil},
	{"V-P4 unlock binary", "SLMP §5.7 p.146", Binary, 0x1630, 0x0000, append(hx("1A 00"), alpha...), pw(false), nil, nil},
}

func TestBodyVectors(t *testing.T) {
	for _, v := range bodyVectors {
		t.Run(v.name, func(t *testing.T) {
			body := v.body(t)
			if body.Command() != v.cmd || body.Subcommand(StyleQL) != v.sub {
				t.Fatalf("command/subcommand = %04X/%04X, want %04X/%04X", body.Command(), body.Subcommand(StyleQL), v.cmd, v.sub)
			}
			// encode == manual bytes
			req, err := NewRequest(Header{Frame3E, v.code, 0, OwnStation}, 0, StyleQL, body)
			if err != nil || !bytes.Equal(req.Data, v.data) {
				t.Fatalf("encode = %q, %v; want %q", req.Data, err, v.data)
			}
			// decode(manual bytes) == value, through the whole frame
			wire, err := EncodeRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := DecodeRequest(wire)
			if err != nil {
				t.Fatal(err)
			}
			got, style, err := ParseBody(dec)
			if err != nil || style != StyleQL || !reflect.DeepEqual(got, body) {
				t.Fatalf("ParseBody = %#v %v %v; want %#v", got, style, err, body)
			}
			if v.respCheck != nil {
				v.respCheck(t, v.resp, v.code)
			}
		})
	}
	// V-T: 0101 response parse and build
	for _, c := range []DataCode{ASCII, Binary} {
		var b []byte
		for _, v := range bodyVectors {
			if v.cmd == 0x0101 && v.code == c {
				b = v.resp
			}
		}
		tn, err := ParseTypeName(b, c)
		if err != nil || tn != (TypeName{"Q02UCPU", 0x0263}) {
			t.Errorf("ParseTypeName(%v) = %v, %v", c, tn, err)
		}
		if enc := AppendTypeName(nil, tn, c); !bytes.Equal(enc, b) {
			t.Errorf("AppendTypeName(%v) = %q, want %q", c, enc, b)
		}
	}
}

// V-D1 device fields [SLMP §5.2 p.38-40, 48]. Number bytes and code bytes are printed separately; the composite uses
// the field order of p.46-50.
func TestDeviceVectors(t *testing.T) {
	rows := []struct {
		name, cite string
		d          DeviceRef
		s          Style
		c          DataCode
		want       []byte
	}{
		{"M1234 0000 binary, number D2 04 00 + code 90H", "SLMP §5.2 p.40, 36", mustDev(t, "M", 1234), StyleQL, Binary, hx("D2 04 00 90")},
		{"M1234 0002 binary, number D2 04 00 00", "SLMP §5.2 p.40, 36", mustDev(t, "M", 1234), StyleIQR, Binary, hx("D2 04 00 00 90 00")},
		{"B1234 hex 0000 binary 34 12 00", "SLMP §5.2 p.40, 36", mustDev(t, "B", 0x1234), StyleQL, Binary, hx("34 12 00 A0")},
		{"B1234 hex 0002 binary 34 12 00 00", "SLMP §5.2 p.40, 36", mustDev(t, "B", 0x1234), StyleIQR, Binary, hx("34 12 00 00 A0 00")},
		{"X 0003 code 9C 00", "SLMP §5.2 p.39", mustDev(t, "X", 0), StyleIQR, Binary, hx("00 00 00 00 9C 00")},
		{"M100 0000 binary 64 00 00 90", "SLMP §5.2 p.48", mustDev(t, "M", 100), StyleQL, Binary, hx("64 00 00 90")},
		{"M100 0000 ASCII M*000100", "SLMP §5.2 p.48", mustDev(t, "M", 100), StyleQL, ASCII, []byte("M*000100")},
		{"M1234 0002 ASCII number 00001234", "SLMP §5.2 p.39", mustDev(t, "M", 1234), StyleIQR, ASCII, []byte("M***00001234")},
		{"X 0002 ASCII X***", "SLMP §5.2 p.39", mustDev(t, "X", 0x1F), StyleIQR, ASCII, []byte("X***0000001F")},
		{"X 0000 ASCII X*", "SLMP §5.2 p.39", mustDev(t, "X", 0x1F), StyleQL, ASCII, []byte("X*00001F")},
	}
	for _, r := range rows {
		got, err := AppendDevice(nil, r.d, r.c, r.s)
		if err != nil || !bytes.Equal(got, r.want) {
			t.Errorf("%s [%s]: AppendDevice = %q, %v", r.name, r.cite, got, err)
		}
		d, n, err := ParseDevice(r.want, r.c, r.s)
		if err != nil || d != r.d || n != len(r.want) {
			t.Errorf("%s [%s]: ParseDevice = %v %d %v", r.name, r.cite, d, n, err)
		}
	}
}

// V-V1 word on the wire [SLMP §5.2 p.42-43]: D350 = 56ABH, D351 = 170FH.
func TestWordVectors(t *testing.T) {
	words(0x56AB, 0x170F)(t, hx("AB 56 0F 17"), Binary)
	words(0x56AB, 0x170F)(t, []byte("56AB170F"), ASCII)
	// bit points [SLMP §5.2 p.41]: five points from M10 = 1,0,1,0,1 -> 10 10 10 / "10101"
	bits(true, false, true, false, true)(t, hx("10 10 10"), Binary)
	bits(true, false, true, false, true)(t, []byte("10101"), ASCII)
}

// V-H1..H3, V-E1, V-E2, V-DERIVED: frame prefixes. Command parts are not printed in the manual figures, so the
// bytes after the prefix are test filler (marked FILLER); only the printed prefix is a manual vector.
func TestHeaderVectors(t *testing.T) {
	filler := func(n int) []byte { return bytes.Repeat([]byte{'0'}, n) }
	// V-H1 FX5 §37.1 p.578 (ASCII, length 24) and p.580 (binary, length 12)
	req := Request{Header: Header{Frame3E, ASCII, 0, OwnStation}, Command: 0x0000, Subcommand: 0, Data: filler(12)}
	wire, err := EncodeRequest(req)
	if err != nil || !strings.HasPrefix(string(wire), "500000FF03FF0000180000") {
		t.Errorf("V-H1 ASCII: %q, %v", wire, err)
	}
	req = Request{Header: Header{Frame3E, Binary, 0, OwnStation}, Data: filler(6)}
	wire, err = EncodeRequest(req)
	if err != nil || !bytes.HasPrefix(wire, hx("50 00 00 FF FF 03 00 0C 00 00 00")) {
		t.Errorf("V-H1 binary: % X, %v", wire, err)
	}
	if n, err := MessageLen(wire[:9]); err != nil || n != 21 {
		t.Errorf("MessageLen = %d, %v", n, err)
	}
	// V-H2 SLMP §4.1 p.19, §4.2 p.27: 4E serial 1234H
	for _, v := range []struct {
		c        DataCode
		req, rsp string
	}{{Binary, "54 00 34 12 00 00", "D4 00 34 12 00 00"}, {ASCII, "", ""}} {
		h := Header{Frame4E, v.c, 0x1234, OwnStation}
		rq, _ := EncodeRequest(Request{Header: h})
		rs := EncodeResponse(h, nil)
		if v.c == Binary {
			if !bytes.HasPrefix(rq, hx(v.req)) || !bytes.HasPrefix(rs, hx(v.rsp)) {
				t.Errorf("V-H2 binary: % X / % X", rq, rs)
			}
		} else if !strings.HasPrefix(string(rq), "540012340000") || !strings.HasPrefix(string(rs), "D40012340000") {
			t.Errorf("V-H2 ASCII: %s / %s", rq, rs)
		}
	}
	// V-H2 3E subheaders [SLMP §4.1 p.19, §4.2 p.27]: 50 00 / "5000", D0 00 / "D000"
	h3 := Header{Frame3E, ASCII, 0, OwnStation}
	if rs := EncodeResponse(h3, nil); !strings.HasPrefix(string(rs), "D000") {
		t.Errorf("3E ASCII response %s", rs)
	}
	// V-H3 field encodings [SLMP §4.1 p.20-25]: network 1AH, I/O 03FFH, timer 10H
	for _, c := range []DataCode{Binary, ASCII} {
		rq, _ := EncodeRequest(Request{Header: Header{Frame3E, c, 0, Route{0x1A, 0xFF, 0x03FF, 0}}, Timer: 0x10})
		if c == Binary && !bytes.Equal(rq[2:7], hx("1A FF FF 03 00")) || c == Binary && !bytes.Equal(rq[9:11], hx("10 00")) {
			t.Errorf("V-H3 binary % X", rq)
		}
		if c == ASCII && (string(rq[4:6]) != "1A" || string(rq[8:12]) != "03FF" || string(rq[18:22]) != "0010") {
			t.Errorf("V-H3 ASCII %s", rq)
		}
	}
	// V-E1 SLMP §4.2 p.29: end code 0000H = 00 00 / "0000"; 0400H = 00 04 / "0400"
	rq := Request{Header: Header{Frame3E, Binary, 0, OwnStation}, Command: 0x0401}
	if e := EncodeErrorResponse(rq, 0x0400, OwnStation, nil); !bytes.Equal(e[9:11], hx("00 04")) {
		t.Errorf("V-E1 binary % X", e)
	}
	rq.Code = ASCII
	if e := EncodeErrorResponse(rq, 0x0400, OwnStation, nil); string(e[18:22]) != "0400" {
		t.Errorf("V-E1 ASCII %s", e)
	}
	// V-E2 FX5 §37.1 p.578/580: normal response lengths (binary 6 = end code + 4 data bytes, ASCII 000CH) and C051H error
	// response (binary length 0BH = 11, ASCII 0016H = 22); command/subcommand echo is not printed -> FILLER 0401/0000.
	hb, ha := Header{Frame3E, Binary, 0, OwnStation}, Header{Frame3E, ASCII, 0, OwnStation}
	if rs := EncodeResponse(hb, filler(4)); !bytes.HasPrefix(rs, hx("D0 00 00 FF FF 03 00 06 00 00 00")) {
		t.Errorf("V-E2 normal binary % X", rs)
	}
	if rs := EncodeResponse(ha, filler(8)); !strings.HasPrefix(string(rs), "D00000FF03FF00000C0000") {
		t.Errorf("V-E2 normal ASCII %s", rs)
	}
	errB := EncodeErrorResponse(Request{Header: hb, Command: 0x0401}, 0xC051, OwnStation, nil)
	want := append(hx("D0 00 00 FF FF 03 00 0B 00 51 C0 00 FF FF 03 00"), hx("01 04 00 00")...)
	if !bytes.Equal(errB, want) {
		t.Errorf("V-E2 binary error % X", errB)
	}
	errA := EncodeErrorResponse(Request{Header: ha, Command: 0x0401}, 0xC051, OwnStation, nil)
	if string(errA) != "D00000FF03FF00"+"0016"+"C051"+"00FF03FF00"+"04010000" {
		t.Errorf("V-E2 ASCII error %s", errA)
	}
	for _, e := range [][]byte{errB, errA} {
		r, err := DecodeResponse(e)
		if err != nil || r.EndCode != 0xC051 || r.Err == nil || r.Err.Route != OwnStation || r.Err.Command != 0x0401 {
			t.Errorf("V-E2 decode %v %v", r, err)
		}
	}
	// V-DERIVED (arithmetic from V-H1 + SLMP §5.2 p.53 device bytes, not a manual frame): read D100 x3, 3E binary
	derived := hx("50 00 00 FF FF 03 00 0C 00 00 00 01 04 00 00 64 00 00 A8 03 00")
	r, err := DecodeRequest(derived)
	if err != nil || r.Command != 0x0401 || r.Timer != 0 || !bytes.Equal(r.Data, hx("64 00 00 A8 03 00")) {
		t.Errorf("V-DERIVED %v %v", r, err)
	}
	if again, _ := EncodeRequest(r); !bytes.Equal(again, derived) {
		t.Errorf("V-DERIVED re-encode % X", again)
	}
}
