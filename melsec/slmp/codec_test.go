// SPDX-License-Identifier: Apache-2.0

package slmp

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func kindOf(err error) ErrKind {
	var de *DecodeError
	if errors.As(err, &de) {
		return de.Kind
	}
	return 0
}

func TestSniff(t *testing.T) {
	cases := []struct {
		in   string
		f    Frame
		c    DataCode
		resp bool
		kind ErrKind
	}{
		{"50 00", Frame3E, Binary, false, 0}, {"54 00 00", Frame4E, Binary, false, 0},
		{"D0 00", Frame3E, Binary, true, 0}, {"D4 00", Frame4E, Binary, true, 0},
		{"5000", Frame3E, ASCII, false, 0}, {"5400", Frame4E, ASCII, false, 0},
		{"D000", Frame3E, ASCII, true, 0}, {"D400", Frame4E, ASCII, true, 0},
	}
	for _, c := range cases {
		b := []byte(c.in)
		if strings.Contains(c.in, " ") {
			b = hx(c.in)
		}
		f, dc, resp, err := Sniff(b)
		if err != nil || f != c.f || dc != c.c || resp != c.resp {
			t.Errorf("Sniff(%q) = %v %v %v %v", c.in, f, dc, resp, err)
		}
	}
	for in, want := range map[string]ErrKind{"": KindShort, "\x50": KindShort, "50": KindShort, "5": KindShort,
		"\x51\x00": KindSubheader, "\x50\x01xx": KindSubheader, "5100": KindSubheader, "50ZZ": KindSubheader, "ZZ00": KindSubheader} {
		if _, _, _, err := Sniff([]byte(in)); kindOf(err) != want {
			t.Errorf("Sniff(%q) kind = %d, want %d (%v)", in, kindOf(err), want, err)
		}
	}
}

func TestPrefixAndMessageLen(t *testing.T) {
	for _, c := range []struct {
		f    Frame
		dc   DataCode
		want int
	}{{Frame3E, Binary, 9}, {Frame4E, Binary, 13}, {Frame3E, ASCII, 18}, {Frame4E, ASCII, 26}} {
		if got := PrefixLen(c.f, c.dc); got != c.want {
			t.Errorf("PrefixLen(%v,%v) = %d, want %d", c.f, c.dc, got, c.want)
		}
		wire, _ := EncodeRequest(Request{Header: Header{c.f, c.dc, 7, OwnStation}, Data: []byte("0123")})
		if n, err := MessageLen(wire[:c.want]); err != nil || n != len(wire) {
			t.Errorf("MessageLen = %d, %v; want %d", n, err, len(wire))
		}
		if _, err := MessageLen(wire[:c.want-1]); kindOf(err) != KindShort {
			t.Errorf("short prefix: %v", err)
		}
	}
	if _, err := MessageLen([]byte("xy")); kindOf(err) == 0 {
		t.Error("garbage prefix accepted")
	}
	if _, err := MessageLen([]byte("5000" + "00FF03FF00" + "00ZZ")); kindOf(err) != KindHex {
		t.Error("bad length hex accepted")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	for _, f := range []Frame{Frame3E, Frame4E} {
		for _, c := range []DataCode{Binary, ASCII} {
			h := Header{f, c, 0xBEEF, Route{1, 2, 0x03E0, 3}}
			if f == Frame3E {
				h.Serial = 0
			}
			req := Request{h, 0x1234, 0x0401, 0x0002, []byte("data")}
			wire, err := EncodeRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeRequest(wire)
			if err != nil || !reflect.DeepEqual(got, req) {
				t.Fatalf("request %v %v: %#v %v", f, c, got, err)
			}
			// success response
			rs, err := DecodeResponse(EncodeResponse(h, []byte("abcd")))
			if err != nil || rs.Header != h || rs.EndCode != 0 || string(rs.Data) != "abcd" || rs.Err != nil {
				t.Fatalf("response %#v %v", rs, err)
			}
			// error response with extra
			at := Route{4, 5, 0x03FF, 6}
			rs, err = DecodeResponse(EncodeErrorResponse(req, 0xC059, at, []byte("xy")))
			want := &ErrInfo{at, 0x0401, 0x0002, []byte("xy")}
			if err != nil || rs.EndCode != 0xC059 || !reflect.DeepEqual(rs.Err, want) || rs.Data != nil {
				t.Fatalf("error response %#v %v", rs, err)
			}
		}
	}
}

func TestShortErrorBody(t *testing.T) {
	// non-zero end code with fewer than 9 bytes of data: no Err, bytes kept (spec/02 §4 decoder rule)
	h := Header{Frame3E, Binary, 0, OwnStation}
	wire := EncodeResponse(h, []byte{1, 2, 3})
	wire[9], wire[10] = 0x51, 0xC0
	rs, err := DecodeResponse(wire)
	if err != nil || rs.EndCode != 0xC051 || rs.Err != nil || !bytes.Equal(rs.Data, []byte{1, 2, 3}) {
		t.Fatalf("%#v %v", rs, err)
	}
}

func TestDecodeErrors(t *testing.T) {
	good, _ := EncodeRequest(Request{Header: Header{Frame4E, Binary, 1, OwnStation}, Command: 1, Data: []byte{9}})
	goodA, _ := EncodeRequest(Request{Header: Header{Frame3E, ASCII, 0, OwnStation}, Command: 1, Data: []byte("09")})
	resp := EncodeResponse(Header{Frame3E, Binary, 0, OwnStation}, nil)
	mut := func(b []byte, i int, v byte) []byte { c := append([]byte(nil), b...); c[i] = v; return c }
	cases := []struct {
		name string
		fn   func() error
		want ErrKind
	}{
		{"empty", func() error { _, e := DecodeRequest(nil); return e }, KindShort},
		{"prefix truncated", func() error { _, e := DecodeRequest(good[:8]); return e }, KindShort},
		{"length too big", func() error { _, e := DecodeRequest(good[:len(good)-1]); return e }, KindLength},
		{"length too small", func() error { _, e := DecodeRequest(append(append([]byte(nil), good...), 0)); return e }, KindLength},
		{"response as request", func() error { _, e := DecodeRequest(resp); return e }, KindSubheader},
		{"request as response", func() error { _, e := DecodeResponse(good); return e }, KindSubheader},
		{"4E fixed bytes", func() error { _, e := DecodeRequest(mut(good, 5, 1)); return e }, KindSubheader},
		{"4E fixed bytes ASCII", func() error {
			a, _ := EncodeRequest(Request{Header: Header{Frame4E, ASCII, 1, OwnStation}, Command: 1})
			_, e := DecodeRequest(mut(a, 11, 'Z'))
			return e
		}, KindSubheader},
		{"ASCII bad hex in route", func() error { _, e := DecodeRequest(mut(goodA, 5, 'z')); return e }, KindHex},
		{"ASCII bad hex in timer", func() error { _, e := DecodeRequest(mut(goodA, 19, 'g')); return e }, KindHex},
		{"ASCII lower case", func() error { _, e := DecodeRequest(mut(goodA, 5, 'a')); return e }, KindHex},
		{"ASCII bad hex in serial", func() error {
			a, _ := EncodeRequest(Request{Header: Header{Frame4E, ASCII, 1, OwnStation}, Command: 1})
			_, e := DecodeRequest(mut(a, 5, 'z'))
			return e
		}, KindHex},
		{"request too short for timer/cmd/sub", func() error {
			b := EncodeResponse(Header{Frame3E, Binary, 0, OwnStation}, []byte{1, 2})
			b[0] = 0x50
			_, e := DecodeRequest(b)
			return e
		}, KindShort},
		{"response without end code", func() error {
			b := EncodeResponse(Header{Frame3E, Binary, 0, OwnStation}, nil)
			b[7] = 1
			_, e := DecodeResponse(b[:len(b)-1])
			return e
		}, KindLength},
		{"response ASCII bad end code", func() error {
			b := EncodeResponse(Header{Frame3E, ASCII, 0, OwnStation}, nil)
			_, e := DecodeResponse(mut(b, len(b)-1, 'x'))
			return e
		}, KindHex},
		{"response bad error area", func() error {
			b := EncodeErrorResponse(Request{Header: Header{Frame3E, ASCII, 0, OwnStation}}, 0xC051, OwnStation, nil)
			_, e := DecodeResponse(mut(b, 24, 'x'))
			return e
		}, KindHex},
	}
	for _, c := range cases {
		err := c.fn()
		if kindOf(err) != c.want {
			t.Errorf("%s: kind %d, want %d (%v)", c.name, kindOf(err), c.want, err)
		}
	}
	if (&DecodeError{KindShort, 3, "x"}).Error() == "" {
		t.Error("empty error text")
	}
}

func TestEncodeRequestErrors(t *testing.T) {
	if _, err := EncodeRequest(Request{Header: Header{Frame: 9}}); kindOf(err) != KindSubheader {
		t.Error("invalid frame accepted")
	}
	if _, err := EncodeRequest(Request{Data: make([]byte, 0x10000)}); kindOf(err) != KindLength {
		t.Error("oversize data accepted")
	}
}

func TestDeviceTable(t *testing.T) {
	syms, bins := map[string]bool{}, map[uint16]bool{}
	for _, d := range Devices {
		if syms[d.Sym] || bins[d.Bin] {
			t.Errorf("duplicate row %s", d.Sym)
		}
		syms[d.Sym], bins[d.Bin] = true, true
		if len(d.ASCII4) != 4 || len(d.ASCII2) > 2 || (d.ASCII2 == "") != d.IQROnly {
			t.Errorf("row %s inconsistent: %+v", d.Sym, d)
		}
		if !strings.HasPrefix(d.ASCII4, d.Sym[:min(len(d.Sym), 4)]) && d.Sym != "S" {
			t.Errorf("row %s ASCII4 %q", d.Sym, d.ASCII4)
		}
	}
	if len(Devices) != 39 {
		t.Errorf("%d rows", len(Devices))
	}
	for alias, want := range map[string]string{"SS": "STS", "SC": "STC", "SN": "STN", "M": "M"} {
		if d, ok := Lookup(alias); !ok || d.Sym != want {
			t.Errorf("Lookup(%s) = %v %v", alias, d.Sym, ok)
		}
	}
	if _, ok := Lookup("Q"); ok {
		t.Error("Lookup(Q) succeeded")
	}
}

func TestDeviceRoundTripAndErrors(t *testing.T) {
	for _, d := range Devices {
		for _, s := range []Style{StyleQL, StyleIQR} {
			for _, c := range []DataCode{Binary, ASCII} {
				ref := DeviceRef{d, 0x1F}
				b, err := AppendDevice([]byte("pre"), ref, c, s)
				if d.IQROnly && s == StyleQL {
					if kindOf(err) != KindDevice {
						t.Errorf("%s QL accepted", d.Sym)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				got, n, err := ParseDevice(b[3:], c, s)
				if err != nil || got != ref || n != len(b)-3 {
					t.Errorf("%s %v %v: %v %d %v", d.Sym, s, c, got, n, err)
				}
			}
		}
	}
	m := mustDev(t, "M", 0)
	for _, c := range []struct {
		d DeviceRef
		c DataCode
		s Style
	}{{DeviceRef{m.Dev, 0x1000000}, Binary, StyleQL}, {DeviceRef{m.Dev, 1000000}, ASCII, StyleQL}} {
		if _, err := AppendDevice(nil, c.d, c.c, c.s); kindOf(err) != KindDevice {
			t.Errorf("overflow accepted: %v", c)
		}
	}
	// padding: space for '*' in the code and for leading zeros [SLMP §5.2 p.38-39 notes]
	if d, _, err := ParseDevice([]byte("M 001234"), ASCII, StyleQL); err != nil || d.No != 1234 || d.Dev.Sym != "M" {
		t.Errorf("space padding: %v %v", d, err)
	}
	if d, _, err := ParseDevice([]byte("X*    1F"), ASCII, StyleQL); err != nil || d.No != 0x1F {
		t.Errorf("space zeros: %v %v", d, err)
	}
	bad := []struct {
		in   []byte
		c    DataCode
		s    Style
		want ErrKind
	}{
		{hx("00 00"), Binary, StyleQL, KindShort}, {[]byte("M*00"), ASCII, StyleQL, KindShort},
		{hx("00 00 00 FE"), Binary, StyleQL, KindDevice}, {hx("00 00 00 51"), Binary, StyleQL, KindDevice},
		{[]byte("Q*000000"), ASCII, StyleQL, KindDevice}, {[]byte("LTS*0000000"), ASCII, StyleQL, KindDevice},
		{[]byte("M*00A000"), ASCII, StyleQL, KindHex}, {[]byte("X*00G000"), ASCII, StyleQL, KindHex},
	}
	for _, c := range bad {
		if _, _, err := ParseDevice(c.in, c.c, c.s); kindOf(err) != c.want {
			t.Errorf("ParseDevice(%q): %d want %d (%v)", c.in, kindOf(err), c.want, err)
		}
	}
}

// roundTrip: every body type, both data codes and styles, through NewRequest -> frame -> ParseBody.
func TestBodyRoundTrip(t *testing.T) {
	for _, s := range []Style{StyleQL, StyleIQR} {
		bodies := []Body{
			BatchRead{mustDev(t, "D", 100), 3, false}, BatchRead{mustDev(t, "M", 7), 16, true},
			BatchWrite{mustDev(t, "D", 100), false, nil, []uint16{1, 0xFFFF}},
			BatchWrite{mustDev(t, "M", 7), true, []bool{true, false, true}, nil},
			RandomRead{Words: []DeviceRef{mustDev(t, "D", 1)}}, RandomRead{DWords: []DeviceRef{mustDev(t, "D", 1)}},
			RandomWriteBits{[]BitPoint{{mustDev(t, "M", 1), true}}},
			RandomWriteWords{Words: []WordPoint{{mustDev(t, "D", 1), 7}}, DWords: []DWordPoint{{mustDev(t, "D", 2), 1 << 31}}},
			ReadTypeName{}, RemotePassword{true, "abcd"}, RemotePassword{false, ""},
		}
		if s == StyleIQR {
			bodies = append(bodies, RandomRead{DWords: []DeviceRef{mustDev(t, "LZ", 0)}},
				RandomWriteWords{DWords: []DWordPoint{{mustDev(t, "LCN", 5), 9}}},
				BatchRead{mustDev(t, "LTN", 0), 8, false})
		}
		for _, b := range bodies {
			for _, c := range []DataCode{Binary, ASCII} {
				req, err := NewRequest(Header{Frame4E, c, 5, OwnStation}, 3, s, b)
				if err != nil {
					t.Fatal(err)
				}
				wire, _ := EncodeRequest(req)
				dec, err := DecodeRequest(wire)
				if err != nil {
					t.Fatal(err)
				}
				got, gs, err := ParseBody(dec)
				wantStyle := s
				if _, ok := b.(ReadTypeName); ok {
					wantStyle = StyleQL
				}
				if _, ok := b.(RemotePassword); ok {
					wantStyle = StyleQL
				}
				if err != nil || gs != wantStyle || !reflect.DeepEqual(got, b) {
					t.Errorf("%T %v %v: %#v %v %v", b, s, c, got, gs, err)
				}
			}
		}
	}
}

func TestBodyEncodeErrors(t *testing.T) {
	d := mustDev(t, "D", 0)
	many := make([]DeviceRef, 256)
	for i := range many {
		many[i] = d
	}
	bad := []Body{
		BatchRead{mustDev(t, "LTN", 0), 1, false}, // iQ-R style device in QL
		BatchWrite{d, false, nil, make([]uint16, 0x10000)}, BatchWrite{mustDev(t, "LTN", 0), false, nil, nil},
		RandomRead{Words: many}, RandomRead{DWords: many}, RandomRead{Words: []DeviceRef{mustDev(t, "LZ", 0)}},
		RandomRead{DWords: []DeviceRef{mustDev(t, "LZ", 0)}},
		RandomWriteBits{make([]BitPoint, 256)}, RandomWriteBits{[]BitPoint{{mustDev(t, "LTS", 0), true}}},
		RandomWriteWords{Words: make([]WordPoint, 256)}, RandomWriteWords{DWords: make([]DWordPoint, 256)},
		RandomWriteWords{Words: []WordPoint{{mustDev(t, "LZ", 0), 1}}},
		RandomWriteWords{DWords: []DWordPoint{{mustDev(t, "LZ", 0), 1}}},
		RemotePassword{true, strings.Repeat("a", 0x10000)},
	}
	for i, b := range bad {
		if _, err := NewRequest(Header{}, 0, StyleQL, b); err == nil {
			t.Errorf("body %d (%T) accepted", i, b)
		}
	}
	// RandomWriteBits/Words with a zero-value body encode to a bare count
	if r, err := NewRequest(Header{}, 0, StyleQL, RandomWriteBits{}); err != nil || !bytes.Equal(r.Data, []byte{0}) {
		t.Errorf("empty random write bits: %v %v", r.Data, err)
	}
}

func TestParseBodyErrors(t *testing.T) {
	req := func(cmd, sub uint16, c DataCode, data string) Request {
		b := []byte(data)
		if c == Binary {
			b = hx(data)
		}
		return Request{Header: Header{Code: c}, Command: cmd, Subcommand: sub, Data: b}
	}
	cases := []struct {
		name string
		r    Request
		want ErrKind
	}{
		{"unknown command", req(0x1001, 0, Binary, ""), KindCommand},
		{"0401 sub 4", req(0x0401, 4, Binary, ""), KindCommand},
		{"0401 sub 0080", req(0x0401, 0x80, Binary, ""), KindCommand},
		{"0403 bit sub", req(0x0403, 1, Binary, ""), KindCommand},
		{"0101 sub", req(0x0101, 1, Binary, ""), KindCommand},
		{"1630 sub", req(0x1630, 1, Binary, ""), KindCommand},
		{"0401 truncated", req(0x0401, 0, Binary, "64 00 00 90 08"), KindShort},
		{"0401 trailing", req(0x0401, 0, Binary, "64 00 00 90 08 00 00"), KindBody},
		{"0401 unknown device", req(0x0401, 0, Binary, "64 00 00 FE 08 00"), KindDevice},
		{"0401 ASCII bad hex", req(0x0401, 0, ASCII, "M*0001000G08"), KindHex},
		{"1401 word count mismatch", req(0x1401, 0, Binary, "64 00 00 A8 02 00 01 00"), KindBody},
		{"1401 bit count mismatch", req(0x1401, 1, Binary, "64 00 00 90 03 00 10"), KindBody},
		{"1401 bit value 2", req(0x1401, 1, Binary, "64 00 00 90 01 00 20"), KindBody},
		{"1401 ASCII bit value", req(0x1401, 1, ASCII, "M*00010000012"), KindBody},
		{"1401 truncated header", req(0x1401, 1, Binary, "64 00"), KindShort},
		{"0403 truncated", req(0x0403, 0, Binary, "01 00"), KindShort},
		{"0403 trailing", req(0x0403, 0, Binary, "01 00 00 00 00 A8 00"), KindBody},
		{"1402 bit value 2", req(0x1402, 1, Binary, "01 32 00 00 90 02"), KindBody},
		{"1402 bit truncated", req(0x1402, 1, Binary, "01 32 00 00 90"), KindShort},
		{"1402 word truncated", req(0x1402, 0, Binary, "01 00 00 00 00 A8 01"), KindShort},
		{"1402 dword truncated", req(0x1402, 0, Binary, "00 01 00 00 00 A8 01 00"), KindShort},
		{"0101 data", req(0x0101, 0, Binary, "00"), KindBody},
		{"1631 length mismatch", req(0x1631, 0, Binary, "04 00 61 62"), KindBody},
		{"1631 truncated", req(0x1631, 0, Binary, "04"), KindShort},
	}
	for _, c := range cases {
		if _, _, err := ParseBody(c.r); kindOf(err) != c.want {
			t.Errorf("%s: kind %d want %d (%v)", c.name, kindOf(err), c.want, err)
		}
	}
	// offsets of nested errors are relative to the request data
	_, _, err := ParseBody(req(0x0403, 0, Binary, "01 00 00 00 00 FE"))
	var de *DecodeError
	if !errors.As(err, &de) || de.Offset != 2+3 {
		t.Errorf("offset = %v", err)
	}
	// ParseBody of a huge point count with little data must not allocate: n comes from 2 bytes at most
	if _, _, err := ParseBody(req(0x1401, 0, Binary, "64 00 00 A8 FF FF")); kindOf(err) != KindBody {
		t.Errorf("huge count: %v", err)
	}
}

func TestValueErrors(t *testing.T) {
	if _, err := ParseBits(hx("00"), 4, Binary); kindOf(err) != KindBody {
		t.Error("ParseBits short")
	}
	if _, err := ParseBits([]byte("0x"), 2, ASCII); kindOf(err) != KindBody {
		t.Error("ParseBits char")
	}
	if _, err := ParseBits(hx("02"), 2, Binary); kindOf(err) != KindBody {
		t.Error("ParseBits nibble")
	}
	if _, err := ParseWords(hx("00"), 1, Binary); kindOf(err) != KindBody {
		t.Error("ParseWords short")
	}
	if _, err := ParseWords([]byte("00ZZ"), 1, ASCII); kindOf(err) != KindHex {
		t.Error("ParseWords hex")
	}
	if _, _, err := ParseRandomRead(hx("00"), 1, 0, Binary); kindOf(err) != KindBody {
		t.Error("ParseRandomRead short")
	}
	if _, _, err := ParseRandomRead([]byte("0000ZZZZZZZZ"), 1, 1, ASCII); kindOf(err) != KindHex {
		t.Error("ParseRandomRead hex")
	}
	if _, err := ParseTypeName(hx("00"), Binary); kindOf(err) != KindBody {
		t.Error("ParseTypeName short")
	}
	if _, err := ParseTypeName([]byte(strings.Repeat(" ", 16)+"ZZZZ"), ASCII); kindOf(err) != KindHex {
		t.Error("ParseTypeName hex")
	}
	// names longer than 16 are cut, shorter padded
	if b := AppendTypeName(nil, TypeName{Name: strings.Repeat("A", 20)}, Binary); len(b) != 18 || b[15] != 'A' {
		t.Errorf("long name %q", b)
	}
	if tn, _ := ParseTypeName(AppendTypeName(nil, TypeName{"", 1}, Binary), Binary); tn.Name != "" || tn.Code != 1 {
		t.Errorf("empty name %v", tn)
	}
}
