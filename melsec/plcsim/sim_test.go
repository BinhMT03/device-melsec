// SPDX-License-Identifier: Apache-2.0

package plcsim

import (
	"bytes"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

func hdr(f slmp.Frame, c slmp.DataCode) slmp.Header {
	return slmp.Header{Frame: f, Code: c, Serial: 0x1234, Route: slmp.OwnStation}
}

func newSim(t *testing.T, preset string, code slmp.DataCode, mod func(*Options)) *Sim {
	t.Helper()
	p, err := Preset(preset)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Profile: p, Code: code}
	if mod != nil {
		mod(&o)
	}
	s := New(o)
	t.Cleanup(func() { s.Close() })
	return s
}

func raw(t *testing.T, h slmp.Header, timer uint16, st slmp.Style, b slmp.Body) []byte {
	t.Helper()
	r, err := slmp.NewRequest(h, timer, st, b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := slmp.EncodeRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func ref(t *testing.T, sym string, no uint32) slmp.DeviceRef {
	t.Helper()
	d, ok := slmp.Lookup(sym)
	if !ok {
		t.Fatal(sym)
	}
	return slmp.DeviceRef{Dev: d, No: no}
}

// call sends one request through Handle and decodes the reply; ok=false when nothing is sent.
func call(t *testing.T, s *Sim, conn ConnID, in []byte) (slmp.Response, bool) {
	t.Helper()
	out, send := s.Handle(conn, in)
	if !send {
		return slmp.Response{}, false
	}
	r, err := slmp.DecodeResponse(out)
	if err != nil {
		t.Fatalf("decode %x: %v", out, err)
	}
	return r, true
}

func end(t *testing.T, s *Sim, in []byte) uint16 {
	t.Helper()
	r, ok := call(t, s, 1, in)
	if !ok {
		t.Fatal("no reply")
	}
	return r.EndCode
}

func TestPresets(t *testing.T) {
	for _, n := range []string{"iqr", "q", "l", "fx5"} {
		if _, err := Preset(n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Preset("x"); err == nil {
		t.Fatal("want error")
	}
}

// Memory write then read for every device kind, both codes, frames and styles (design §4.3 memory tests).
func TestMemoryRoundTrip(t *testing.T) {
	for _, code := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
		for _, f := range []slmp.Frame{slmp.Frame3E, slmp.Frame4E} {
			s := newSim(t, "iqr", code, nil)
			h, st := hdr(f, code), slmp.StyleIQR
			// bit units on a bit device, odd count
			bits := []bool{true, false, true}
			if e := end(t, s, raw(t, h, 0, st, slmp.BatchWrite{Head: ref(t, "M", 100), Bits: true, BitVals: bits})); e != 0 {
				t.Fatal(e)
			}
			if got, _ := s.Bits("M", 100, 3); !reflect.DeepEqual(got, bits) {
				t.Fatal(got)
			}
			r, _ := call(t, s, 1, raw(t, h, 0, st, slmp.BatchRead{Head: ref(t, "M", 100), Points: 3, Bits: true}))
			if got, _ := slmp.ParseBits(r.Data, 3, code); !reflect.DeepEqual(got, bits) || r.Serial != 0x1234 && f == slmp.Frame4E {
				t.Fatal(got, r.Serial)
			}
			// word units on D, on a bit device (16 points per word), on LCN (2-word units), LTN read
			end(t, s, raw(t, h, 0, st, slmp.BatchWrite{Head: ref(t, "D", 5), Words: []uint16{1, 0xBEEF}}))
			end(t, s, raw(t, h, 0, st, slmp.BatchWrite{Head: ref(t, "M", 16), Words: []uint16{0x0003}}))
			end(t, s, raw(t, h, 0, st, slmp.BatchWrite{Head: ref(t, "LCN", 2), Words: []uint16{7, 8}}))
			if w, _ := s.Words("D", 5, 2); w[1] != 0xBEEF {
				t.Fatal(w)
			}
			if b, _ := s.Bits("M", 16, 3); !b[0] || !b[1] || b[2] {
				t.Fatal(b)
			}
			if w, _ := s.Words("LCN", 2, 2); w[0] != 7 || w[1] != 8 {
				t.Fatal(w)
			}
			must(t, s.SetWords("LTN", 1, 0x11, 0x22, 3, 0))
			r, _ = call(t, s, 1, raw(t, h, 0, st, slmp.BatchRead{Head: ref(t, "LTN", 1), Points: 4}))
			if w, _ := slmp.ParseWords(r.Data, 4, code); w[0] != 0x11 || w[2] != 3 {
				t.Fatal(w)
			}
			// 1402 words + dwords, 0403 readback; dword = low word at the lower number
			e := end(t, s, raw(t, h, 0, st, slmp.RandomWriteWords{
				Words:  []slmp.WordPoint{{Dev: ref(t, "D", 20), Val: 0x1234}, {Dev: ref(t, "M", 32), Val: 0x8001}},
				DWords: []slmp.DWordPoint{{Dev: ref(t, "D", 30), Val: 0xAABBCCDD}, {Dev: ref(t, "LCN", 1), Val: 5}}}))
			if e != 0 {
				t.Fatal(e)
			}
			if w, _ := s.Words("D", 30, 2); w[0] != 0xCCDD || w[1] != 0xAABB {
				t.Fatal(w)
			}
			r, _ = call(t, s, 1, raw(t, h, 0, st, slmp.RandomRead{
				Words: []slmp.DeviceRef{ref(t, "D", 20), ref(t, "M", 32)}, DWords: []slmp.DeviceRef{ref(t, "D", 30), ref(t, "LTN", 1)}}))
			w, d, err := slmp.ParseRandomRead(r.Data, 2, 2, code)
			if err != nil || w[0] != 0x1234 || w[1] != 0x8001 || d[0] != 0xAABBCCDD || d[1] != 0x22<<16|0x11 {
				t.Fatal(w, d, err)
			}
			// 1402 bits incl. long timer views
			must(t, s.SetWords("LTN", 0, 0, 0, 0, 0))
			if e := end(t, s, raw(t, h, 0, st, slmp.RandomWriteBits{Points: []slmp.BitPoint{
				{Dev: ref(t, "Y", 0x10), On: true}, {Dev: ref(t, "LTS", 0), On: true}, {Dev: ref(t, "LTC", 0), On: true}}})); e != 0 {
				t.Fatal(e)
			}
			if w, _ := s.Words("LTN", 0, 4); w[2] != 3 {
				t.Fatal(w)
			}
			if b, _ := s.Bits("LTS", 0, 1); !b[0] {
				t.Fatal(b)
			}
			// retentive alias SS/SC/SN
			must(t, s.SetWords("SN", 3, 9))
			if w, _ := s.Words("STN", 3, 1); w[0] != 9 {
				t.Fatal(w)
			}
		}
	}
}

func TestMemoryAPIErrors(t *testing.T) {
	s := newSim(t, "fx5", slmp.Binary, nil)
	if s.SetWords("V", 0, 1) == nil || s.SetBits("D", 0, true) == nil || s.SetBits("M", 8192, true) == nil ||
		s.SetWords("D", 65536, 1) == nil {
		t.Fatal("want errors")
	}
	if _, err := s.Words("V", 0, 1); err == nil {
		t.Fatal()
	}
	if _, err := s.Words("D", 65535, 2); err == nil {
		t.Fatal()
	}
	if _, err := s.Bits("V", 0, 1); err == nil {
		t.Fatal()
	}
	if _, err := s.Bits("D", 0, 1); err == nil {
		t.Fatal()
	}
}

type ruleCase struct {
	name   string
	preset string
	code   slmp.DataCode
	style  slmp.Style
	body   slmp.Body
	want   uint16
	setup  func(*Sim)
}

func TestRules(t *testing.T) {
	r := func(sym string, no uint32) slmp.DeviceRef { return ref(t, sym, no) }
	bigBits := make([]bool, 7169)
	words := func(n int) []uint16 { return make([]uint16, n) }
	var manyW []slmp.DeviceRef
	for i := 0; i < 193; i++ {
		manyW = append(manyW, r("D", uint32(i)))
	}
	var manyB []slmp.BitPoint
	for i := 0; i < 189; i++ {
		manyB = append(manyB, slmp.BitPoint{Dev: r("M", uint32(i))})
	}
	run := func(s *Sim) { s.SetRun(true, false) }
	cases := []ruleCase{
		{"S07 style not in profile", "q", 0, slmp.StyleIQR, slmp.BatchRead{Head: r("D", 0), Points: 1}, 0xC059, nil},
		{"S09 device not in profile", "fx5", 0, slmp.StyleQL, slmp.BatchRead{Head: r("V", 0), Points: 1}, 0x4030, nil},
		{"S09 write device missing", "fx5", 0, slmp.StyleQL, slmp.BatchWrite{Head: r("ZR", 0), Words: words(1)}, 0x4030, nil},
		{"S10 0401 LTS", "iqr", 0, slmp.StyleIQR, slmp.BatchRead{Head: r("LTS", 0), Points: 1, Bits: true}, 0xC05B, nil},
		{"S10 1401 LTN", "iqr", 0, slmp.StyleIQR, slmp.BatchWrite{Head: r("LTN", 0), Words: words(4)}, 0xC05B, nil},
		{"S10 0403 LCS", "iqr", 0, slmp.StyleIQR, slmp.RandomRead{Words: []slmp.DeviceRef{r("LCS", 0)}}, 0xC05B, nil},
		{"S11 0403 TS", "iqr", 0, slmp.StyleIQR, slmp.RandomRead{Words: []slmp.DeviceRef{r("TS", 0)}}, 0x4032, nil},
		{"S11 1402 CC", "iqr", 0, slmp.StyleIQR, slmp.RandomWriteWords{Words: []slmp.WordPoint{{Dev: r("CC", 0)}}}, 0x4032, nil},
		{"S11 q allows TS", "q", 0, slmp.StyleQL, slmp.RandomRead{Words: []slmp.DeviceRef{r("TS", 0)}}, 0, nil},
		{"S12 bits on word dev", "iqr", 0, slmp.StyleIQR, slmp.BatchRead{Head: r("D", 0), Points: 1, Bits: true}, 0xC05C, nil},
		{"S12 write bits on word dev", "iqr", 0, slmp.StyleIQR, slmp.BatchWrite{Head: r("D", 0), Bits: true, BitVals: []bool{true}}, 0xC05C, nil},
		{"S12 1402 bit on word dev", "q", 0, slmp.StyleQL, slmp.RandomWriteBits{Points: []slmp.BitPoint{{Dev: r("D", 0)}}}, 0xC05C, nil},
		{"S13 zero words", "q", 0, slmp.StyleQL, slmp.BatchRead{Head: r("D", 0)}, 0xC051, nil},
		{"S13 too many words", "q", 0, slmp.StyleQL, slmp.BatchRead{Head: r("D", 0), Points: 961}, 0xC051, nil},
		{"S13 write too many", "q", 0, slmp.StyleQL, slmp.BatchWrite{Head: r("D", 0), Words: words(961)}, 0xC051, nil},
		{"S13 LCN odd write", "iqr", 0, slmp.StyleIQR, slmp.BatchWrite{Head: r("LCN", 0), Words: words(3)}, 0xC051, nil},
		{"S14 zero bits", "q", 0, slmp.StyleQL, slmp.BatchRead{Head: r("M", 0), Bits: true}, 0xC052, nil},
		{"S14 too many bits", "q", 0, slmp.StyleQL, slmp.BatchRead{Head: r("M", 0), Points: 7169, Bits: true}, 0xC052, nil},
		{"S14 write too many bits", "q", 0, slmp.StyleQL, slmp.BatchWrite{Head: r("M", 0), Bits: true, BitVals: bigBits}, 0xC052, nil},
		{"S14 ASCII limit 3584", "q", slmp.ASCII, slmp.StyleQL, slmp.BatchRead{Head: r("M", 0), Points: 3585, Bits: true}, 0xC052, nil},
		{"S15 1402 bits over", "q", 0, slmp.StyleQL, slmp.RandomWriteBits{Points: manyB}, 0xC053, nil},
		{"S15 1402 bits none", "q", 0, slmp.StyleQL, slmp.RandomWriteBits{}, 0xC053, nil},
		{"S15 0403 over", "q", 0, slmp.StyleQL, slmp.RandomRead{Words: manyW[:150], DWords: manyW[150:193]}, 0xC054, nil},
		{"S15 0403 none", "q", 0, slmp.StyleQL, slmp.RandomRead{}, 0xC054, nil},
		{"S15 1402 words cost", "q", 0, slmp.StyleQL, slmp.RandomWriteWords{Words: func() (w []slmp.WordPoint) {
			for i := 0; i < 161; i++ {
				w = append(w, slmp.WordPoint{Dev: r("D", uint32(i))})
			}
			return
		}()}, 0xC054, nil},
		{"S15 1402 none", "q", 0, slmp.StyleQL, slmp.RandomWriteWords{}, 0xC054, nil},
		{"S16 LTN not multiple of 4", "iqr", 0, slmp.StyleIQR, slmp.BatchRead{Head: r("LTN", 0), Points: 3}, 0xC051, nil},
		{"S17 bits beyond", "q", 0, slmp.StyleQL, slmp.BatchRead{Head: r("M", 8190), Points: 3, Bits: true}, 0xC056, nil},
		{"S17 words beyond", "q", 0, slmp.StyleQL, slmp.BatchRead{Head: r("D", 65535), Points: 2}, 0xC056, nil},
		{"S17 write beyond", "q", 0, slmp.StyleQL, slmp.BatchWrite{Head: r("D", 65535), Words: words(2)}, 0xC056, nil},
		{"S17 write bits beyond", "q", 0, slmp.StyleQL, slmp.BatchWrite{Head: r("M", 8191), Bits: true, BitVals: []bool{true, true}}, 0xC056, nil},
		{"S17 0403 beyond", "q", 0, slmp.StyleQL, slmp.RandomRead{DWords: []slmp.DeviceRef{r("D", 65535)}}, 0xC056, nil},
		{"S17 1402 bit beyond", "q", 0, slmp.StyleQL, slmp.RandomWriteBits{Points: []slmp.BitPoint{{Dev: r("M", 8192)}}}, 0xC056, nil},
		{"S17 1402 word beyond", "q", 0, slmp.StyleQL, slmp.RandomWriteWords{DWords: []slmp.DWordPoint{{Dev: r("D", 65535)}}}, 0xC056, nil},
		{"S18 1401 RUN", "q", 0, slmp.StyleQL, slmp.BatchWrite{Head: r("D", 0), Words: words(1)}, 0x0055, run},
		{"S18 1401 bits RUN", "q", 0, slmp.StyleQL, slmp.BatchWrite{Head: r("M", 0), Bits: true, BitVals: []bool{true}}, 0x0055, run},
		{"S18 1402 bits RUN", "l", 0, slmp.StyleQL, slmp.RandomWriteBits{Points: []slmp.BitPoint{{Dev: r("M", 0)}}}, 0x0055, run},
		{"S18 1402 words RUN", "fx5", 0, slmp.StyleQL, slmp.RandomWriteWords{Words: []slmp.WordPoint{{Dev: r("D", 0)}}}, 0x0055, run},
		{"S18 reads allowed RUN", "q", 0, slmp.StyleQL, slmp.BatchRead{Head: r("D", 0), Points: 1}, 0, run},
		{"S18 online change", "q", 0, slmp.StyleQL, slmp.BatchWrite{Head: r("D", 0), Words: words(1)}, 0, func(s *Sim) { s.SetRun(true, true) }},
		{"S29 0101 iqr", "iqr", 0, slmp.StyleQL, slmp.ReadTypeName{}, 0, nil},
	}
	for _, c := range cases {
		s := newSim(t, c.preset, c.code, nil)
		if c.setup != nil {
			c.setup(s)
		}
		if got := end(t, s, raw(t, hdr(slmp.Frame3E, c.code), 0, c.style, c.body)); got != c.want {
			t.Errorf("%s: end code %04X, want %04X", c.name, got, c.want)
		}
	}
}

func TestS29TypeName(t *testing.T) {
	for n, want := range map[string]slmp.TypeName{"iqr": {Name: "R04CPU", Code: 0x4800}, "q": {Name: "Q03UDVCPU", Code: 0x0366},
		"l": {Name: "L06CPU", Code: 0x0544}, "fx5": {Name: "FX5UCPU", Code: 0}} {
		for _, code := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
			s := newSim(t, n, code, nil)
			r, _ := call(t, s, 1, raw(t, hdr(slmp.Frame3E, code), 0, slmp.StyleQL, slmp.ReadTypeName{}))
			if got, err := slmp.ParseTypeName(r.Data, code); err != nil || got != want {
				t.Errorf("%s: %v %v", n, got, err)
			}
		}
	}
}

func TestEarlyRules(t *testing.T) {
	ok := raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleQL, slmp.BatchRead{Head: ref(t, "D", 0), Points: 1})
	s := newSim(t, "q", slmp.Binary, nil)
	// S-01 data code mismatch: ASCII to a binary port, no reply
	if _, ok := call(t, s, 1, raw(t, hdr(slmp.Frame3E, slmp.ASCII), 0, slmp.StyleQL, slmp.BatchRead{Head: ref(t, "D", 0), Points: 1})); ok {
		t.Error("S-01 replied")
	}
	// S-02 garbage, 4E on a 3E-only profile, response subheader, short input, 4E non-zero fixed field
	for name, b := range map[string][]byte{
		"garbage": {0x12, 0x00, 1, 2, 3}, "short": {0x50}, "4E": raw(t, hdr(slmp.Frame4E, slmp.Binary), 0, slmp.StyleQL, slmp.ReadTypeName{}),
		"response": slmp.EncodeResponse(hdr(slmp.Frame3E, slmp.Binary), nil),
	} {
		if out, act := s.handle(1, b); act != actClose || out != nil {
			t.Errorf("S-02 %s: act %v", name, act)
		}
	}
	s4 := newSim(t, "iqr", slmp.Binary, nil)
	bad := raw(t, hdr(slmp.Frame4E, slmp.Binary), 0, slmp.StyleQL, slmp.ReadTypeName{})
	bad[4] = 1
	if _, act := s4.handle(1, bad); act != actClose {
		t.Error("S-02 4E fixed field")
	}
	// S-03 length mismatch, short request; serial echoed (S-24) in error responses; route own station (S-25)
	long := append(raw(t, hdr(slmp.Frame4E, slmp.Binary), 0, slmp.StyleQL, slmp.ReadTypeName{}), 0)
	rsp, _ := call(t, s4, 1, long)
	if rsp.EndCode != 0xC061 || rsp.Serial != 0x1234 || rsp.Err == nil || rsp.Err.Route != slmp.OwnStation {
		t.Errorf("S-03/24/25: %+v", rsp)
	}
	trunc := ok[:len(ok)-4]
	if e := end(t, s, trunc); e != 0xC061 {
		t.Errorf("S-03 truncated: %04X", e)
	}
	// S-03 body not consumed exactly
	extra := append(append([]byte(nil), ok...), 0xAA)
	extra[7]++
	if e := end(t, s, extra); e != 0xC061 {
		t.Errorf("S-03 body: %04X", e)
	}
	// S-04 ASCII not hex (3E and 4E)
	for _, f := range []slmp.Frame{slmp.Frame3E, slmp.Frame4E} {
		sa := newSim(t, "iqr", slmp.ASCII, nil)
		a := raw(t, hdr(f, slmp.ASCII), 0, slmp.StyleQL, slmp.BatchRead{Head: ref(t, "D", 0), Points: 1})
		a[len(a)-1] = 'G'
		if e := end(t, sa, a); e != 0xC050 {
			t.Errorf("S-04: %04X", e)
		}
		a = raw(t, hdr(f, slmp.ASCII), 0, slmp.StyleQL, slmp.ReadTypeName{})
		a[len(a)-8] = 'Z' // inside the header region of the command
		if e := end(t, sa, a); e != 0xC050 {
			t.Errorf("S-04 cmd: %04X", e)
		}
	}
	// S-05 route
	h := hdr(slmp.Frame3E, slmp.Binary)
	h.Route.Network = 1
	if e := end(t, s, raw(t, h, 0, slmp.StyleQL, slmp.ReadTypeName{})); e != 0xC05F {
		t.Errorf("S-05: %04X", e)
	}
	// S-07 unknown command and subcommand; S-08 unknown device code
	for _, mod := range []func([]byte){func(b []byte) { b[11] = 0x99 }, func(b []byte) { b[13] = 0x07 }} {
		b := append([]byte(nil), ok...)
		mod(b)
		if e := end(t, s, b); e != 0xC059 {
			t.Errorf("S-07: %04X", e)
		}
	}
	b := append([]byte(nil), ok...)
	b[18] = 0xFF
	if e := end(t, s, b); e != 0xC05C {
		t.Errorf("S-08: %04X", e)
	}
	// IQR-only device under a 0000/0001 subcommand is also unknown to the codec
	b = raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleIQR, slmp.BatchRead{Head: ref(t, "LTN", 0), Points: 4})
	b[13], b[14] = 0, 0
	if e := end(t, s4, b); e != 0xC05C {
		t.Errorf("S-08 style: %04X", e)
	}
	if len(s.Log()) == 0 {
		t.Error("no log")
	}
}

func TestPassword(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newSim(t, "q", slmp.Binary, func(o *Options) { o.Password = "abcd"; o.Clock = func() time.Time { return now } })
	h := hdr(slmp.Frame3E, slmp.Binary)
	rd := raw(t, h, 0, slmp.StyleQL, slmp.BatchRead{Head: ref(t, "D", 0), Points: 1})
	pw := func(conn ConnID, lock bool, p string) uint16 {
		r, _ := call(t, s, conn, raw(t, h, 0, slmp.StyleQL, slmp.RemotePassword{Lock: lock, Password: p}))
		return r.EndCode
	}
	rdEnd := func() uint16 { r, _ := call(t, s, 1, rd); return r.EndCode }
	if rdEnd() != 0xC201 { // S-06
		t.Fatal("S-06")
	}
	if r, _ := call(t, s, 1, raw(t, h, 0, slmp.StyleQL, slmp.ReadTypeName{})); r.EndCode != 0xC201 {
		t.Fatal("S-06 0101")
	}
	if pw(1, true, "wrong") != 0 { // S-20: 1631 while locked is a no-op, password not checked [SLMP §5.7 p.142]
		t.Fatal("S-20 lock while locked")
	}
	if pw(1, false, "wrong") != 0xC200 || pw(1, false, "abc") != 0xC200 { // S-19
		t.Fatal("S-19")
	}
	if pw(1, false, "abcd") != 0 || rdEnd() != 0 {
		t.Fatal("unlock")
	}
	if pw(1, false, "zzz") != 0 { // S-20 unlock while unlocked, not checked
		t.Fatal("S-20 unlock")
	}
	if pw(2, true, "abcd") != 0xC204 { // S-21
		t.Fatal("S-21")
	}
	if pw(1, true, "bad!") != 0xC200 {
		t.Fatal("lock wrong pw")
	}
	if pw(1, true, "abcd") != 0 || rdEnd() != 0xC201 {
		t.Fatal("lock")
	}
	// S-22 TCP close while unlocked locks again
	pw(1, false, "abcd")
	s.connClosed(2)
	if rdEnd() != 0 {
		t.Fatal("other conn closed")
	}
	s.connClosed(1)
	if rdEnd() != 0xC201 {
		t.Fatal("S-22 close")
	}
	// S-22 UDP idle 10 min via the injected clock
	u := connFor(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	if pw(u, false, "abcd") != 0 {
		t.Fatal()
	}
	now = now.Add(9 * time.Minute)
	if r, _ := call(t, s, u, rd); r.EndCode != 0 {
		t.Fatal("within idle")
	}
	now = now.Add(11 * time.Minute)
	if r, _ := call(t, s, u, rd); r.EndCode != 0xC201 {
		t.Fatal("S-22 idle")
	}
	// disabled password: 1630/1631 succeed without effect
	s2 := newSim(t, "q", slmp.Binary, nil)
	if r, _ := call(t, s2, 1, raw(t, h, 0, slmp.StyleQL, slmp.RemotePassword{Password: "x"})); r.EndCode != 0 {
		t.Fatal("disabled")
	}
}

func TestFaults(t *testing.T) {
	var f Fault
	s := newSim(t, "iqr", slmp.Binary, func(o *Options) { o.OnRequest = func(slmp.Request) Fault { return f } })
	in := raw(t, hdr(slmp.Frame4E, slmp.Binary), 1, slmp.StyleQL, slmp.BatchRead{Head: ref(t, "D", 0), Points: 1})
	if _, act := s.handle(1, in); act != actSend {
		t.Fatal("baseline")
	}
	f = Fault{Drop: true}
	if _, act := s.handle(1, in); act != actNone {
		t.Fatal("drop")
	}
	f = Fault{Close: true}
	if _, act := s.handle(1, in); act != actClose {
		t.Fatal("close")
	}
	f = Fault{Raw: []byte{1, 2, 3}}
	if out, send := s.Handle(1, in); !send || !bytes.Equal(out, []byte{1, 2, 3}) {
		t.Fatal("raw")
	}
	f = Fault{EndCode: 0x1234}
	if e := end(t, s, in); e != 0x1234 {
		t.Fatal(e)
	}
	// S-23: iqr honours the timer (Timer=1 -> 250 ms), the command is not executed
	f = Fault{Delay: 400 * time.Millisecond}
	must(t, s.SetWords("D", 0, 7))
	st := time.Now()
	wr := raw(t, hdr(slmp.Frame4E, slmp.Binary), 1, slmp.StyleQL, slmp.BatchWrite{Head: ref(t, "D", 0), Words: []uint16{9}})
	r, _ := call(t, s, 1, wr)
	if r.EndCode != 0xC05E || time.Since(st) > 380*time.Millisecond {
		t.Fatalf("S-23: %04X after %v", r.EndCode, time.Since(st))
	}
	if w, _ := s.Words("D", 0, 1); w[0] != 7 {
		t.Fatal("executed")
	}
	// delay shorter than the timer, and timer 0 (unlimited): replied normally
	f = Fault{Delay: 10 * time.Millisecond}
	if e := end(t, s, in); e != 0 {
		t.Fatal(e)
	}
	// q does not honour the timer
	sq := newSim(t, "q", slmp.Binary, func(o *Options) {
		o.OnRequest = func(slmp.Request) Fault { return Fault{Delay: 300 * time.Millisecond} }
	})
	if e := end(t, sq, raw(t, hdr(slmp.Frame3E, slmp.Binary), 1, slmp.StyleQL, slmp.BatchRead{Head: ref(t, "D", 0), Points: 1})); e != 0 {
		t.Fatal(e)
	}
}

// --- transports ---

func dial(t *testing.T, network string, a net.Addr) net.Conn {
	t.Helper()
	c, err := net.Dial(network, a.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	must(t, c.SetDeadline(time.Now().Add(3*time.Second)))
	return c
}

func readResp(t *testing.T, c net.Conn) slmp.Response {
	t.Helper()
	b, err := readMsg(c)
	if err != nil {
		t.Fatal(err)
	}
	r, err := slmp.DecodeResponse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTCP(t *testing.T) {
	for _, code := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
		s := newSim(t, "iqr", code, nil)
		addr, err := s.ListenTCP("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		must(t, s.SetWords("D", 0, 0x1111, 0x2222))
		c := dial(t, "tcp", addr)
		h := hdr(slmp.Frame4E, code)
		rd := raw(t, h, 0, slmp.StyleIQR, slmp.BatchRead{Head: ref(t, "D", 0), Points: 2})
		// reassembly across segments: 1-byte writes (REQ-03 server side)
		for i := range rd {
			mustWrite(t, c, rd[i:i+1])
		}
		r := readResp(t, c)
		if w, _ := slmp.ParseWords(r.Data, 2, code); w[1] != 0x2222 || r.Serial != 0x1234 {
			t.Fatal(w, r.Serial)
		}
		// S-27 pipelining: two requests in one write answered in order
		h2 := h
		h2.Serial = 0x4321
		rd2 := raw(t, h2, 0, slmp.StyleIQR, slmp.BatchRead{Head: ref(t, "D", 1), Points: 1})
		mustWrite(t, c, append(append([]byte(nil), rd...), rd2...))
		if a, b := readResp(t, c), readResp(t, c); a.Serial != 0x1234 || b.Serial != 0x4321 {
			t.Fatal(a.Serial, b.Serial)
		}
		// S-01: no reply, connection stays up; S-02 garbage closes it
		other := slmp.Binary
		if code == slmp.Binary {
			other = slmp.ASCII
		}
		mustWrite(t, c, raw(t, hdr(slmp.Frame3E, other), 0, slmp.StyleQL, slmp.ReadTypeName{}))
		mustWrite(t, c, raw(t, hdr(slmp.Frame3E, code), 0, slmp.StyleQL, slmp.ReadTypeName{}))
		if r := readResp(t, c); r.EndCode != 0 {
			t.Fatal("after S-01")
		}
		mustWrite(t, c, []byte("\x01\x01\x01\x01"))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("want EOF, got %v", err)
		}
	}
}

func TestTCPClose(t *testing.T) {
	s := newSim(t, "q", slmp.Binary, func(o *Options) {
		o.Password = "abcd"
		o.OnRequest = func(r slmp.Request) Fault { return Fault{Close: r.Command == 0x0101} }
	})
	addr, _ := s.ListenTCP("127.0.0.1:0")
	c := dial(t, "tcp", addr)
	h := hdr(slmp.Frame3E, slmp.Binary)
	mustWrite(t, c, raw(t, h, 0, slmp.StyleQL, slmp.RemotePassword{Password: "abcd"}))
	if r := readResp(t, c); r.EndCode != 0 {
		t.Fatal(r.EndCode)
	}
	// Close fault: client sees EOF; the dropped connection locks the port again (S-22)
	mustWrite(t, c, raw(t, h, 0, slmp.StyleQL, slmp.ReadTypeName{}))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
	c2 := dial(t, "tcp", addr)
	mustWrite(t, c2, raw(t, h, 0, slmp.StyleQL, slmp.BatchRead{Head: ref(t, "D", 0), Points: 1}))
	if r := readResp(t, c2); r.EndCode != 0xC201 {
		t.Fatalf("%04X", r.EndCode)
	}
}

// S-26: connection beyond MaxConns is accepted and closed immediately.
func TestConnLimit(t *testing.T) {
	s := newSim(t, "fx5", slmp.Binary, func(o *Options) { o.Profile.MaxConns = 2 })
	addr, _ := s.ListenTCP("127.0.0.1:0")
	rd := raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleQL, slmp.ReadTypeName{})
	a, b := dial(t, "tcp", addr), dial(t, "tcp", addr)
	for _, c := range []net.Conn{a, b} { // make sure both are registered
		mustWrite(t, c, rd)
		readResp(t, c)
	}
	c := dial(t, "tcp", addr)
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
	a.Close()
	// a slot frees up once the server notices the close
	deadline := time.Now().Add(2 * time.Second)
	for {
		d := dial(t, "tcp", addr)
		mustWrite(t, d, rd)
		if b, err := readMsg(d); err == nil && len(b) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot not freed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUDP(t *testing.T) {
	for _, preset := range []string{"iqr", "q"} {
		s := newSim(t, preset, slmp.Binary, nil)
		addr, err := s.ListenUDP("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		c := dial(t, "udp", addr)
		mustWrite(t, c, raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleQL, slmp.ReadTypeName{}))
		buf := make([]byte, 1000)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if r, err := slmp.DecodeResponse(buf[:n]); err != nil || r.EndCode != 0 {
			t.Fatal(r, err)
		}
		// S-03 on UDP: length field != datagram size
		mustWrite(t, c, append(raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleQL, slmp.ReadTypeName{}), 0))
		n, _ = c.Read(buf)
		if r, _ := slmp.DecodeResponse(buf[:n]); r.EndCode != 0xC061 {
			t.Fatalf("%04X", r.EndCode)
		}
	}
}

// S-28: q/l/fx5 discard a UDP request while one is in progress; iqr queues it.
func TestUDPBusy(t *testing.T) {
	for preset, want := range map[string]int{"q": 1, "iqr": 2} {
		s := newSim(t, preset, slmp.Binary, func(o *Options) {
			o.OnRequest = func(slmp.Request) Fault { return Fault{Delay: 200 * time.Millisecond} }
		})
		addr, _ := s.ListenUDP("127.0.0.1:0")
		c := dial(t, "udp", addr)
		must(t, c.SetDeadline(time.Now().Add(900*time.Millisecond)))
		rd := raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleQL, slmp.ReadTypeName{})
		mustWrite(t, c, rd)
		time.Sleep(50 * time.Millisecond)
		mustWrite(t, c, rd)
		got := 0
		for buf := make([]byte, 100); ; got++ {
			if _, err := c.Read(buf); err != nil {
				break
			}
		}
		if got != want {
			t.Errorf("%s: %d replies, want %d", preset, got, want)
		}
	}
}

func TestClose(t *testing.T) {
	s := newSim(t, "q", slmp.Binary, nil)
	a, _ := s.ListenTCP("127.0.0.1:0")
	if _, err := s.ListenUDP("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	c := dial(t, "tcp", a)
	mustWrite(t, c, raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleQL, slmp.ReadTypeName{}))
	readResp(t, c)
	s.Close()
	s.Close() // idempotent; Close waits for every server goroutine
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("conn still open")
	}
	if _, err := s.ListenTCP("127.0.0.1:0"); err == nil {
		t.Fatal("listen after close")
	}
	if _, err := s.ListenUDP("127.0.0.1:0"); err == nil {
		t.Fatal("listen after close")
	}
	if _, err := s.ListenTCP("256.0.0.1:0"); err == nil {
		t.Fatal("bad addr")
	}
	if _, err := s.ListenUDP("256.0.0.1:0"); err == nil {
		t.Fatal("bad addr")
	}
}

// Two connections writing/reading disjoint ranges under -race.
func TestConcurrent(t *testing.T) {
	s := newSim(t, "iqr", slmp.Binary, nil)
	addr, _ := s.ListenTCP("127.0.0.1:0")
	done := make(chan error, 2)
	for k := uint32(0); k < 2; k++ {
		go func(k uint32) {
			c, err := net.Dial("tcp", addr.String())
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				done <- err
				return
			}
			for i := 0; i < 200; i++ {
				v := uint16(i)
				wr := raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleQL, slmp.BatchWrite{Head: ref(t, "D", k*100), Words: []uint16{v}})
				rd := raw(t, hdr(slmp.Frame3E, slmp.Binary), 0, slmp.StyleQL, slmp.BatchRead{Head: ref(t, "D", k*100), Points: 1})
				mustWrite(t, c, append(wr, rd...))
				for j := 0; j < 2; j++ {
					b, err := readMsg(c)
					if err != nil {
						done <- err
						return
					}
					if r, err := slmp.DecodeResponse(b); err != nil || r.EndCode != 0 || j == 1 && (len(r.Data) != 2 || r.Data[0] != byte(v)) {
						done <- io.ErrUnexpectedEOF
						return
					}
				}
			}
			done <- nil
		}(k)
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, c net.Conn, b []byte) {
	t.Helper()
	_, err := c.Write(b)
	must(t, err)
}
