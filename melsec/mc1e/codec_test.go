// SPDX-License-Identifier: Apache-2.0

package mc1e

import (
	"errors"
	"testing"
)

func kindOf(err error) ErrKind {
	var de *DecodeError
	if errors.As(err, &de) {
		return de.Kind
	}
	return 0
}

func TestEncodeRequestErrors(t *testing.T) {
	d := ref(t, "D", "0")
	for name, r := range map[string]Request{
		"command":   {Cmd: 0x04, Head: d, Points: 1},
		"points0":   {Cmd: ReadWords, Head: d},
		"points257": {Cmd: ReadWords, Head: d, Points: 257},
		"device":    {Cmd: ReadWords, Points: 1},
		"data":      {Cmd: WriteWords, Head: d, Points: 1, Data: []byte{1}},
	} {
		if _, err := EncodeRequest(r); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	b, err := EncodeRequest(Request{Cmd: ReadWords, Head: d, Points: 256})
	if err != nil || b[10] != 0 {
		t.Fatalf("256 points: % X, %v", b, err)
	}
	if r, err := DecodeRequest(b); err != nil || r.Points != 256 {
		t.Fatalf("decode 256: %+v, %v", r, err)
	}
}

func TestDecodeRequestErrors(t *testing.T) {
	ok := hx(t, "01 FF 0A 00 00 00 00 00 20 44 01 00")
	for _, c := range []struct {
		name string
		b    []byte
		kind ErrKind
	}{
		{"empty", nil, KindShort},
		{"short", ok[:11], KindShort},
		{"command", hx(t, "04 FF 0A 00"), KindCommand},
		{"device", hx(t, "01 FF 0A 00 00 00 00 00 20 46 01 00"), KindDevice},
		{"fixed", hx(t, "01 FF 0A 00 00 00 00 00 20 44 01 01"), KindLength},
		{"long", append(append([]byte{}, ok...), 0), KindLength},
		{"write short", hx(t, "03 FF 0A 00 00 00 00 00 20 44 02 00 01 00"), KindLength},
		{"15H length", hx(t, "15 FF 0A"), KindLength},
	} {
		if _, err := DecodeRequest(c.b); kindOf(err) != c.kind {
			t.Errorf("%s: %v, want kind %d", c.name, err, c.kind)
		}
	}
	if _, err := DecodeRequest(hx(t, "15 FF 0A 00")); err != nil {
		t.Error(err)
	}
}

func TestRequestLen(t *testing.T) {
	for _, c := range []struct {
		p    string
		want int
	}{
		{"00 FF 0A 00 64 00 00 00 20 4D 08 00", 12},
		{"02 FF 0A 00 32 00 00 00 20 4D 0C 00", 18},
		{"03 FF 0A 00 64 00 00 00 20 44 03 00", 18},
		{"03 FF 0A 00 64 00 00 00 20 44 00 00", 12 + 512},
	} {
		if n, err := RequestLen(hx(t, c.p)); err != nil || n != c.want {
			t.Errorf("%s = %d, %v; want %d", c.p, n, err, c.want)
		}
	}
	if _, err := RequestLen(hx(t, "00 FF")); kindOf(err) != KindShort {
		t.Error("short prefix")
	}
	for _, b := range []byte{0x04, 0x15, 0x50, 0xFF} {
		if _, err := RequestLen([]byte{b}); kindOf(err) != KindCommand {
			t.Errorf("subheader %02X", b)
		}
	}
}

func TestResponseErrors(t *testing.T) {
	rd := Request{Cmd: ReadWords, Points: 1}
	if _, err := ResponseLen(rd, []byte{0x81}); kindOf(err) != KindShort {
		t.Error("short")
	}
	if _, err := DecodeResponse(rd, hx(t, "80 00 00 00")); kindOf(err) != KindSubheader {
		t.Error("subheader")
	}
	if _, err := DecodeResponse(rd, hx(t, "81 00 00")); kindOf(err) != KindLength {
		t.Error("length")
	}
	if n, err := ResponseLen(Request{Cmd: WriteWords, Points: 4}, hx(t, "83 00")); err != nil || n != 2 {
		t.Errorf("write ok len %d, %v", n, err)
	}
	if n, _ := ResponseLen(Request{Cmd: ReadBits, Points: 5}, hx(t, "80 00")); n != 5 {
		t.Errorf("bit read len %d", n)
	}
}

func TestEndError(t *testing.T) {
	r, err := DecodeResponse(Request{Cmd: ReadWords, Points: 1}, hx(t, "81 57"))
	if err != nil || r.Err() == nil || r.Err().Error() != "melsec: 1E end code 57H cmd=01H" {
		t.Fatalf("%v %v", r.Err(), err)
	}
	r, _ = DecodeResponse(Request{Cmd: ReadWords, Points: 1}, hx(t, "81 5B 10 00"))
	if got := r.Err().Error(); got != "melsec: 1E end code 5BH abnormal 10H cmd=01H" {
		t.Error(got)
	}
	if got := EncodeErrorResponse(0x50, EndASCII, 0); string(got) != "\xD0\x50" {
		t.Errorf("% X", got)
	}
}

func TestValues(t *testing.T) {
	for _, v := range [][]bool{nil, {true}, {true, false}, {false, true, true}, {true, true, true, true, false}} {
		b := AppendBits(nil, v)
		got, err := ParseBits(b, len(v))
		if err != nil || len(got) != len(v) {
			t.Fatalf("%v: %v %v", v, got, err)
		}
		for i := range v {
			if got[i] != v[i] {
				t.Errorf("%v -> %v", v, got)
			}
		}
	}
	if _, err := ParseBits([]byte{1}, 3); err == nil {
		t.Error("bits length")
	}
	if _, err := ParseWords([]byte{1}, 1); err == nil {
		t.Error("words length")
	}
	if _, err := ParseWords(nil, -1); err == nil {
		t.Error("negative")
	}
	if w, err := ParseWords(AppendWords(nil, []uint16{1, 0xFFFE}), 2); err != nil || w[0] != 1 || w[1] != 0xFFFE {
		t.Error(w, err)
	}
}

func TestAddress(t *testing.T) {
	for _, c := range []struct {
		sym, addr, str string
		ok             bool
	}{
		{"X", "17", "X017", true}, {"X", "377", "X377", true}, {"X", "18", "", false}, {"X", "", "", false},
		{"Y", "0777", "Y777", true}, {"D", "8511", "D8511", true}, {"CN", "200", "CN200", true}, {"D", "-1", "", false},
		{"D", "99999999999", "", false}, {"B", "1", "", false}, {"d", "1", "", false},
	} {
		r, err := ParseAddress(c.sym, c.addr)
		if (err == nil) != c.ok || (c.ok && r.String() != c.str) {
			t.Errorf("%s%s: %v %v", c.sym, c.addr, r, err)
		}
	}
	if r := ref(t, "X", "17"); r.No != 15 {
		t.Error(r.No)
	}
	if _, ok := lookupCode(0x4D20); !ok {
		t.Error("lookupCode M")
	}
}
