// SPDX-License-Identifier: Apache-2.0

package mc1e

import "testing"

func TestSegments(t *testing.T) {
	for _, c := range []struct {
		m    Model
		sym  string
		want []Segment
	}{
		{FX3U, "D", []Segment{{0, 7999}, {8000, 8511}}},
		{FX3U, "R", []Segment{{0, 32767}}},
		{FX3G, "R", []Segment{{0, 23999}}},
		{FX3S, "R", nil},
		{FX3U, "X", []Segment{{0, 255}}},
		{FX3S, "Y", []Segment{{0, 13}}},
		{FX3U, "M", []Segment{{0, 7679}, {8000, 8511}}},
		{FX3S, "CN", []Segment{{0, 31}, {200, 255}}},
		{FX3U, "TS", []Segment{{0, 511}}},
		{FX3G, "S", []Segment{{0, 4095}}},
		{FX3U, "Z", nil},
		{0, "D", nil},
		{Model(9), "D", nil},
	} {
		got := Segments(c.m, c.sym)
		if len(got) != len(c.want) {
			t.Errorf("%d %s = %v, want %v", c.m, c.sym, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%d %s = %v, want %v", c.m, c.sym, got, c.want)
			}
		}
	}
	for _, m := range []Model{FX3S, FX3G, FX3U} {
		for _, d := range devices {
			if m == FX3S && d.Sym == "R" {
				continue
			}
			if Segments(m, d.Sym) == nil {
				t.Errorf("model %d has no %s", m, d.Sym)
			}
		}
	}
}

func TestMaxPoints(t *testing.T) {
	m, _ := Lookup("M")
	d, _ := Lookup("D")
	for _, c := range []struct {
		cmd  Command
		dev  Device
		want int
	}{
		{ReadBits, m, 256}, {WriteBits, m, 160}, {ReadWords, m, 32}, {WriteWords, m, 10}, {ReadWords, d, 64}, {WriteWords, d, 64},
	} {
		if got := MaxPoints(c.cmd, c.dev, 0); got != c.want {
			t.Errorf("%d %s = %d, want %d", c.cmd, c.dev.Sym, got, c.want)
		}
	}
}

func req(t *testing.T, cmd Command, sym, addr string, n int) Request {
	t.Helper()
	return Request{Cmd: cmd, PC: OwnPC, Head: ref(t, sym, addr), Points: n, Data: make([]byte, WriteLen(cmd, n))}
}

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		name string
		m    Model
		r    Request
		rule string
		end  byte
	}{
		{"ok D", FX3U, req(t, ReadWords, "D", "0", 64), "", 0},
		{"ok D8000 seg", FX3U, req(t, ReadWords, "D", "8000", 3), "", 0},
		{"ok bits", FX3U, req(t, ReadBits, "M", "100", 256), "", 0},
		{"ok write bits", FX3U, req(t, WriteBits, "M", "100", 160), "", 0},
		{"ok M words", FX3U, req(t, ReadWords, "M", "7664", 1), "", 0},
		{"ok M8000 words", FX3U, req(t, ReadWords, "M", "8000", 32), "", 0},
		{"ok X words", FX3U, req(t, ReadWords, "X", "020", 1), "", 0},
		{"ok Y words FX3S", FX3S, req(t, ReadWords, "Y", "0", 1), "", 0},
		{"ok CN220", FX3U, req(t, ReadWords, "CN", "220", 64), "", 0},
		{"ok CN199", FX3U, req(t, ReadWords, "CN", "199", 1), "", 0},
		{"ok 15H", 0, Request{Cmd: ReadModel}, "", 0},
		{"model", 0, req(t, ReadWords, "D", "0", 1), "device-not-on-model", 0x56},
		{"R on FX3S", FX3S, req(t, ReadWords, "R", "0", 1), "device-not-on-model", 0x56},
		{"bit cmd word dev", FX3U, req(t, ReadBits, "D", "0", 1), "bit-command-on-word-device", 0x58},
		{"head mult 16", FX3U, req(t, ReadWords, "M", "10", 1), "word-head-not-multiple-of-16", 0x58},
		{"CN odd", FX3U, req(t, ReadWords, "CN", "200", 3), "cn200-odd-points", 0x57},
		{"head outside", FX3U, req(t, ReadWords, "D", "99999", 1), "head-outside-range", 0x58},
		{"gap M", FX3U, req(t, ReadBits, "M", "7700", 1), "head-outside-range", 0x58},
		{"points 65", FX3U, req(t, ReadWords, "D", "0", 65), "points-over-limit", 0x57},
		{"points 0", FX3U, req(t, ReadWords, "D", "0", 0), "points-over-limit", 0x57},
		{"bit words 33", FX3U, req(t, ReadWords, "M", "0", 33), "points-over-limit", 0x57},
		{"span D", FX3U, req(t, ReadWords, "D", "7999", 2), "span-leaves-segment", 0x57},
		{"span C", FX3U, req(t, ReadWords, "CN", "199", 2), "span-leaves-segment", 0x57},
		{"span M", FX3U, req(t, ReadBits, "M", "7679", 2), "span-leaves-segment", 0x57},
		{"span CN255", FX3U, req(t, ReadWords, "CN", "254", 6), "span-leaves-segment", 0x57},
		{"span X words", FX3U, req(t, ReadWords, "X", "360", 2), "span-leaves-segment", 0x57},
		{"data length", FX3U, Request{Cmd: WriteWords, Head: ref(t, "D", "0"), Points: 2, Data: []byte{1}}, "write-data-length", 0x57},
	} {
		got := Check(c.m, c.r)
		switch {
		case c.rule == "" && got != nil:
			t.Errorf("%s: %v", c.name, got)
		case c.rule != "" && (got == nil || got.Rule != c.rule || got.End != c.end):
			t.Errorf("%s: %v, want %s %02X", c.name, got, c.rule, c.end)
		}
	}
	if got := Check(FX3U, req(t, ReadWords, "D", "0", 65)); got.Error() != "mc1e: rule points-over-limit (end code 57H)" {
		t.Error(got)
	}
}
