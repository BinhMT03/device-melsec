// SPDX-License-Identifier: Apache-2.0

package blackbox

// Rules S-30..S-41 of the fx3 preset (1E frame, binary, TCP; docs/design/mc1e-codec.md §3.2) and the 1E memory round
// trips (§4.3). Expected end codes are literals from docs/spec/05 §1.1 and the rule table, not from mc1e.Check.
// Rules and code citations: [FX3-ADP §7.3 p.59-61; §7.5 p.70-82; §10.3.2 p.160; §10.3.3 p.161].

import (
	"reflect"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/plcsim"
)

// okReply is a normal 1E reply: subheader sub, end code 00H, then data.
func okReply(sub byte, data ...byte) []byte { return append([]byte{sub, 0x00}, data...) }

// S-30: a subheader above 03H other than 15H is answered with sub|80H and end code 50H; the bytes already buffered on
// the connection are discarded and the connection stays open [FX3-ADP §10.3.2 p.160]. The 3E, 4E and ASCII frames
// are the bench probe (L4 log 2026-11-26: D0 50, D4 50, B5 50). 06H is the 1E command outside v1 (REQ-20).
func TestS30_UnsupportedSubheaderEndCode50(t *testing.T) {
	sim, addr := start1E(t)
	c := dial1E(t, addr)
	if err := sim.SetWords("D", 100, 0x1234); err != nil {
		t.Fatal(err)
	}
	read := f1E(0x01, 0xFF, 10, code1E["D"], 100, 1)
	cases := []struct {
		name string
		in   []byte
		want []byte
	}{
		{"3E binary read D100", []byte{0x50, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0x0C, 0x00,
			0x10, 0x00, 0x01, 0x04, 0x00, 0x00, 0x64, 0x00, 0x00, 0xA8, 0x01, 0x00}, []byte{0xD0, 0x50}},
		{"4E binary read D100", []byte{0x54, 0x00, 0x34, 0x12, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0x0C, 0x00,
			0x10, 0x00, 0x01, 0x04, 0x00, 0x00, 0x64, 0x00, 0x00, 0xA8, 0x01, 0x00}, []byte{0xD4, 0x50}},
		{"3E ASCII read D100", []byte("5000" + "00FF03FF00" + "0C00" + "1000" + "0104" + "0000" + "000064" + "A8" + "0100"),
			[]byte{0xB5, 0x50}},
		{"06H", []byte{0x06, 0xFF, 0x0A, 0x00, 0x64, 0x00, 0x00, 0x00, 0x20, 0x44, 0x01, 0x00}, []byte{0x86, 0x50}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := dial1E(t, addr)
			c.expect(tc.in, tc.want)
			// the same connection still serves a following read
			c.expect(read, okReply(0x81, 0x34, 0x12))
		})
	}
	// 15H is served, not rejected: 95 00 F3 00 (FX3U model code F3H) [FX3-ADP §7.6.3 p.90; L4 log]
	c.expect(readModel(0xFF, 10), []byte{0x95, 0x00, 0xF3, 0x00})
	c.expect(read, okReply(0x81, 0x34, 0x12))
}

// S-31: PC No. other than FFH is answered 5BH with abnormal code 10H [FX3-ADP §10.3.3 p.161; L4 log 81 5B 10 00].
// Checked before the request is decoded, for 15H too (95 5B 10 00).
func TestS31_PCNoNotFFH(t *testing.T) {
	_, addr := start1E(t)
	c := dial1E(t, addr)
	for _, pc := range []byte{0x00, 0x01, 0xFE} {
		c.expect(f1E(0x01, pc, 10, code1E["D"], 100, 1), []byte{0x81, 0x5B, 0x10, 0x00})
		c.expect(f1E(0x03, pc, 10, code1E["D"], 100, 1, 0x01, 0x00), []byte{0x83, 0x5B, 0x10, 0x00})
		c.expect(readModel(pc, 10), []byte{0x95, 0x5B, 0x10, 0x00})
	}
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 100, 1), okReply(0x81, 0x00, 0x00))
}

// S-32: a device code that is not an FX3 1E device is answered 56H [FX3-ADP §10.3.2 p.160]. ZR (5A52H) is a 3E-only
// device, not in the 1E table. The "not on the model" branch (SIM-CHOICE, OQ-49) is checked with the TS memory removed
// from the profile: the request passes the rule check and the sim has no memory for it.
func TestS32_DeviceCodeNotInTable56(t *testing.T) {
	_, addr := start1E(t)
	c := dial1E(t, addr)
	c.expect(f1E(0x01, 0xFF, 10, 0x5A52, 100, 1), []byte{0x81, 0x56})
	c.expect(f1E(0x01, 0xFF, 10, 0x0000, 100, 1), []byte{0x81, 0x56})
	c.expect(f1E(0x03, 0xFF, 10, 0x5A52, 100, 1, 0x01, 0x00), []byte{0x83, 0x56})

	t.Run("TS memory absent (SIM-CHOICE OQ-49)", func(t *testing.T) {
		_, addr := start1E(t, func(o *plcsim.Options) { delete(o.Profile.Devices, "TS") })
		dial1E(t, addr).expect(f1E(0x00, 0xFF, 10, code1E["TS"], 3, 1), []byte{0x80, 0x56})
	})
}

// S-33: word device in a bit-unit command (00H, 02H) is answered 58H [FX3-ADP §10.3.2 p.160].
func TestS33_WordDeviceInBitCommand58(t *testing.T) {
	_, addr := start1E(t)
	c := dial1E(t, addr)
	c.expect(f1E(0x00, 0xFF, 10, code1E["D"], 100, 1), []byte{0x80, 0x58})
	c.expect(f1E(0x02, 0xFF, 10, code1E["D"], 100, 1, 0x10), []byte{0x82, 0x58})
	c.expect(f1E(0x00, 0xFF, 10, code1E["CN"], 10, 1), []byte{0x80, 0x58})
	c.expect(f1E(0x00, 0xFF, 10, code1E["TN"], 10, 1), []byte{0x80, 0x58})
	c.expect(f1E(0x00, 0xFF, 10, code1E["R"], 10, 1), []byte{0x80, 0x58})
}

// S-34: word-unit command (01H, 03H) on a bit device with a head that is not a multiple of 16 is answered 58H
// [FX3-ADP §10.3.2 p.160; §7.5.5 p.78]. The positive case checks the word packing: b0 of the low byte is the head
// device (M16), so the word 0005H reads back as M16 on, M17 off, M18 on, M19 off.
func TestS34_BitHeadNotMultipleOf16Word58(t *testing.T) {
	sim, addr := start1E(t)
	c := dial1E(t, addr)
	c.expect(f1E(0x01, 0xFF, 10, code1E["M"], 100, 1), []byte{0x81, 0x58})
	c.expect(f1E(0x01, 0xFF, 10, code1E["M"], 8, 1), []byte{0x81, 0x58})
	c.expect(f1E(0x03, 0xFF, 10, code1E["Y"], 8, 1, 0x01, 0x00), []byte{0x83, 0x58})

	if err := sim.SetBits("M", 16, true, false, true, false); err != nil {
		t.Fatal(err)
	}
	c.expect(f1E(0x01, 0xFF, 10, code1E["M"], 16, 1), okReply(0x81, 0x05, 0x00))
}

// S-35: CN200 and up take two points per counter, so an odd point count is answered 57H [FX3-ADP §7.5.5 p.80].
// The 32-bit value is two words, low word first (CN200 = 2345H, 0001H -> 12345H).
func TestS35_CN200OddPoints57(t *testing.T) {
	sim, addr := start1E(t)
	c := dial1E(t, addr)
	c.expect(f1E(0x03, 0xFF, 10, code1E["CN"], 200, 3, zeros(6)...), []byte{0x83, 0x57})
	c.expect(f1E(0x01, 0xFF, 10, code1E["CN"], 200, 3), []byte{0x81, 0x57})
	if err := sim.SetWords("CN", 200, 0x2345, 0x0001); err != nil {
		t.Fatal(err)
	}
	c.expect(f1E(0x01, 0xFF, 10, code1E["CN"], 200, 2), okReply(0x81, 0x45, 0x23, 0x01, 0x00))
}

// S-36: head outside every segment of the device is answered 58H [FX3-ADP §10.3.2 p.160; L4 log D99999 -> 81 58].
// D8512 is the first number past the last D segment (8000-8511).
func TestS36_HeadOutsideSegment58(t *testing.T) {
	_, addr := start1E(t)
	c := dial1E(t, addr)
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 8512, 1), []byte{0x81, 0x58})
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 99999, 1), []byte{0x81, 0x58})
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 8511, 1), okReply(0x81, 0x00, 0x00))
}

// S-37: points over the per-command limit are answered 57H [FX3-ADP §7.4 p.68; §10.3.2 p.160; L4 log D0 x 65 -> 81 57].
// Limits used (design §2.4): 00H 256 points; 02H 160 points; 01H 64 words on word devices and 32 on bit devices;
// 03H 64 words on word devices and 10 on bit devices.
func TestS37_PointsOverLimit57(t *testing.T) {
	_, addr := start1E(t)
	c := dial1E(t, addr)
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 0, 65), []byte{0x81, 0x57})
	c.expect(f1E(0x01, 0xFF, 10, code1E["M"], 0, 33), []byte{0x81, 0x57})
	c.expect(f1E(0x03, 0xFF, 10, code1E["D"], 0, 65, zeros(130)...), []byte{0x83, 0x57})
	c.expect(f1E(0x03, 0xFF, 10, code1E["M"], 0, 11, zeros(22)...), []byte{0x83, 0x57})
	c.expect(f1E(0x02, 0xFF, 10, code1E["M"], 0, 161, zeros(81)...), []byte{0x82, 0x57})

	// the limits themselves are accepted (00H = 256 points)
	c.expect(f1E(0x00, 0xFF, 10, code1E["M"], 0, 0), okReply(0x80, zeros(128)...))
	c.expect(f1E(0x01, 0xFF, 10, code1E["M"], 0, 32), okReply(0x81, zeros(64)...))
	c.expect(f1E(0x03, 0xFF, 10, code1E["D"], 0, 64, zeros(128)...), okReply(0x83))
}

// S-38: head + points leaves the head's segment (D7999/D8000, C199/C200, M7679/M8000, end of range) -> 57H
// [FX3-ADP §10.3.2 p.160; L4 log D7999 x 2 -> 81 57]. The M and C cases are SIM-CHOICE (OQ-49).
func TestS38_HeadPlusPointsLeavesSegment57(t *testing.T) {
	_, addr := start1E(t)
	c := dial1E(t, addr)
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 7999, 2), []byte{0x81, 0x57})
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 8511, 2), []byte{0x81, 0x57})
	c.expect(f1E(0x01, 0xFF, 10, code1E["CN"], 199, 2), []byte{0x81, 0x57})
	c.expect(f1E(0x00, 0xFF, 10, code1E["M"], 7679, 2), []byte{0x80, 0x57})
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 7998, 2), okReply(0x81, zeros(4)...))
}

// S-39: write data length different from the points is answered 57H. Over TCP the sim reads by the points field, so
// only Sim.Handle (fuzz, unit tests) can send a request of the wrong length; the test therefore calls Handle.
func TestS39_WriteDataLengthNot57(t *testing.T) {
	sim, _ := start1E(t)
	cases := []struct {
		name string
		in   []byte
		want []byte
	}{
		{"03H D100 x2, data short", f1E(0x03, 0xFF, 10, code1E["D"], 100, 2, 1, 2), []byte{0x83, 0x57}},
		{"03H D100 x2, data long", f1E(0x03, 0xFF, 10, code1E["D"], 100, 2, 1, 2, 3, 4, 5, 6), []byte{0x83, 0x57}},
		{"02H M0 x4, data short", f1E(0x02, 0xFF, 10, code1E["M"], 0, 4, 0x10), []byte{0x82, 0x57}},
	}
	for _, tc := range cases {
		if got := h1E(t, sim, tc.in); string(got) != string(tc.want) {
			t.Errorf("%s: got % X, want % X", tc.name, got, tc.want)
		}
	}
}

// S-40: a delay beyond Timer x 250 ms (Timer != 0) is answered 60H at Timer x 250 ms and the command is not executed
// (SIM-CHOICE, OQ-49) [FX3-ADP §10.3.2 p.160]. Timer 0 waits forever, so a delay only slows the reply.
func TestS40_MonitoringTimerExpiry60(t *testing.T) {
	delay := func(d time.Duration, only func(mc1e.Request) bool) func(*plcsim.Options) {
		return func(o *plcsim.Options) {
			o.OnRequest1E = func(r mc1e.Request) plcsim.Fault {
				if only != nil && !only(r) {
					return plcsim.Fault{}
				}
				return plcsim.Fault{Delay: d}
			}
		}
	}
	t.Run("delay beyond Timer", func(t *testing.T) {
		_, addr := start1E(t, delay(1500*time.Millisecond, nil))
		c := dial1E(t, addr)
		start := time.Now()
		c.expect(f1E(0x01, 0xFF, 4, code1E["D"], 100, 1), []byte{0x81, 0x60}) // Timer 4 = 1 s
		if el := time.Since(start); el < 900*time.Millisecond || el > 1400*time.Millisecond {
			t.Fatalf("reply after %v, want about 1 s (Timer x 250 ms), not the 1.5 s delay", el)
		}
	})
	t.Run("Timer 0 waits", func(t *testing.T) {
		_, addr := start1E(t, delay(300*time.Millisecond, nil))
		c := dial1E(t, addr)
		start := time.Now()
		c.expect(f1E(0x01, 0xFF, 0, code1E["D"], 100, 1), okReply(0x81, zeros(2)...))
		if el := time.Since(start); el < 300*time.Millisecond {
			t.Fatalf("reply after %v, want the full 300 ms delay", el)
		}
	})
	t.Run("timed-out write is not executed (SIM-CHOICE OQ-49)", func(t *testing.T) {
		sim, addr := start1E(t, delay(1500*time.Millisecond, func(r mc1e.Request) bool { return r.Cmd == mc1e.WriteWords }))
		c := dial1E(t, addr)
		c.expect(f1E(0x03, 0xFF, 4, code1E["D"], 100, 1, 0x34, 0x12), []byte{0x83, 0x60})
		c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 100, 1), okReply(0x81, 0x00, 0x00))
		if w := mustWords(t, sim, "D", 100, 1); w[0] != 0 {
			t.Fatalf("D100 = %04XH after the 60H reply, want unchanged 0000H", w[0])
		}
	})
}

// S-41: a connection beyond MaxConns (4 for fx3, [FX3-ADP §6.11 p.49]) is accepted and closed at once (SIM-CHOICE,
// OQ-48, as S-26). A closed connection frees its slot.
func TestS41_FifthConnectionAcceptedAndClosed(t *testing.T) {
	_, addr := start1E(t)
	read := f1E(0x01, 0xFF, 10, code1E["D"], 100, 1)
	held := make([]*conn1E, 0, 4)
	for i := 0; i < 4; i++ {
		c := dial1E(t, addr)
		c.expect(read, okReply(0x81, zeros(2)...)) // registered once it has answered
		held = append(held, c)
	}
	fifth := dial1E(t, addr)
	_, _ = fifth.c.Write(read) // the peer may already have closed: a write error is part of the outcome
	if _, err := fifth.read(4); !isClosed1E(err) {
		t.Fatalf("5th connection: got %v, want accepted and closed", err)
	}
	held[0].expect(read, okReply(0x81, zeros(2)...))

	held[0].c.Close()
	reused := false
	for i := 0; i < 50 && !reused; i++ {
		n := dial1E(t, addr)
		_, _ = n.c.Write(read)
		b, err := n.read(4)
		reused = err == nil && len(b) == 4 && b[0] == 0x81 && b[1] == 0x00
		if !reused {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !reused {
		t.Fatal("freed slot not reused after a client closed")
	}
}

// ---- memory round trips (design §4.3): TCP writes against Sim.Bits/Words, and preloads read back over TCP ----

func mustWords(t testing.TB, sim *plcsim.Sim, sym string, no uint32, n int) []uint16 {
	t.Helper()
	w, err := sim.Words(sym, no, n)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// TestMem1E_BitDevicesRoundTrip: X Y M S TS CS in bit units. The data 10 11 00 is five points 1 0 1 1 0, first point in
// the upper nibble [FX3-ADP §7.3.4 p.66].
func TestMem1E_BitDevicesRoundTrip(t *testing.T) {
	sim, addr := start1E(t)
	want := []bool{true, false, true, true, false}
	for _, sym := range []string{"X", "Y", "M", "S", "TS", "CS"} {
		t.Run(sym, func(t *testing.T) {
			c := dial1E(t, addr)
			c.expect(f1E(0x02, 0xFF, 10, code1E[sym], 3, 5, 0x10, 0x11, 0x00), []byte{0x82, 0x00})
			got, err := sim.Bits(sym, 3, 5)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("Sim.Bits after 02H = %v, %v; want %v", got, err, want)
			}
			c.expect(f1E(0x00, 0xFF, 10, code1E[sym], 3, 5), []byte{0x80, 0x00, 0x10, 0x11, 0x00})

			if err := sim.SetBits(sym, 40, want...); err != nil {
				t.Fatal(err)
			}
			c.expect(f1E(0x00, 0xFF, 10, code1E[sym], 40, 5), []byte{0x80, 0x00, 0x10, 0x11, 0x00})
		})
	}
}

// TestMem1E_WordDevicesRoundTrip: D (values of the manual vector V1E-06), R, TN, CN below 200, and the M device in word
// units (a bit device addressed by 03H/01H on a 16-point boundary).
func TestMem1E_WordDevicesRoundTrip(t *testing.T) {
	sim, addr := start1E(t)
	c := dial1E(t, addr)
	c.expect(f1E(0x03, 0xFF, 10, code1E["D"], 100, 3, 0x34, 0x12, 0x76, 0x98, 0x09, 0x01), []byte{0x83, 0x00})
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 100, 3), okReply(0x81, 0x34, 0x12, 0x76, 0x98, 0x09, 0x01))
	if w := mustWords(t, sim, "D", 100, 3); !reflect.DeepEqual(w, []uint16{0x1234, 0x9876, 0x0109}) {
		t.Fatalf("Sim.Words D100 = %04X", w)
	}

	cases := []struct {
		sym  string
		no   uint32
		data []byte
		w    []uint16
	}{
		{"R", 500, []byte{0x01, 0x00, 0x02, 0x00}, []uint16{1, 2}},
		{"TN", 10, []byte{0xCD, 0xAB}, []uint16{0xABCD}},
		{"CN", 10, []byte{0x02, 0x01, 0x04, 0x03}, []uint16{0x0102, 0x0304}},
	}
	for _, tc := range cases {
		n := len(tc.w)
		c.expect(f1E(0x03, 0xFF, 10, code1E[tc.sym], tc.no, byte(n), tc.data...), []byte{0x83, 0x00})         //nolint:gosec // G115: n <= 2
		c.expect(f1E(0x01, 0xFF, 10, code1E[tc.sym], tc.no, byte(n)), append([]byte{0x81, 0x00}, tc.data...)) //nolint:gosec // G115: n <= 2
		if w := mustWords(t, sim, tc.sym, tc.no, n); !reflect.DeepEqual(w, tc.w) {
			t.Errorf("%s%d: Sim.Words = %04X, want %04X", tc.sym, tc.no, w, tc.w)
		}
	}

	if err := sim.SetWords("TN", 20, 0xBEEF); err != nil {
		t.Fatal(err)
	}
	c.expect(f1E(0x01, 0xFF, 10, code1E["TN"], 20, 1), okReply(0x81, 0xEF, 0xBE))

	// bit device in word units: word 0005H at M16 sets M16 and M18 (b0 and b2 of the low byte)
	c.expect(f1E(0x03, 0xFF, 10, code1E["M"], 16, 1, 0x05, 0x00), []byte{0x83, 0x00})
	c.expect(f1E(0x00, 0xFF, 10, code1E["M"], 16, 4), []byte{0x80, 0x00, 0x10, 0x10})
	c.expect(f1E(0x01, 0xFF, 10, code1E["M"], 16, 1), okReply(0x81, 0x05, 0x00))
}

// TestMem1E_CN200PairsAndD8000 covers 32-bit counters (two words, low word first, CN200+) and the D8000 segment.
// The sim stores CN200+ at memory index 200 + 2 (n - 200) (design §3.1), so counter CN201 is index 202 in Sim.Words.
func TestMem1E_CN200PairsAndD8000(t *testing.T) {
	sim, addr := start1E(t)
	c := dial1E(t, addr)
	if err := sim.SetWords("CN", 200, 0x2345, 0x0001); err != nil {
		t.Fatal(err)
	}
	c.expect(f1E(0x01, 0xFF, 10, code1E["CN"], 200, 2), okReply(0x81, 0x45, 0x23, 0x01, 0x00))
	c.expect(f1E(0x03, 0xFF, 10, code1E["CN"], 201, 2, 0x78, 0x56, 0x34, 0x12), []byte{0x83, 0x00})
	c.expect(f1E(0x01, 0xFF, 10, code1E["CN"], 201, 2), okReply(0x81, 0x78, 0x56, 0x34, 0x12))
	if w := mustWords(t, sim, "CN", 202, 2); !reflect.DeepEqual(w, []uint16{0x5678, 0x1234}) {
		t.Fatalf("Sim.Words CN202 = %04X, want 5678 1234", w)
	}

	// D8000 x 3 preload as on the bench (L4 log: 81 00 C8 00 FB 5E 08 00)
	if err := sim.SetWords("D", 8000, 0x00C8, 0x5EFB, 0x0008); err != nil {
		t.Fatal(err)
	}
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 8000, 3), okReply(0x81, 0xC8, 0x00, 0xFB, 0x5E, 0x08, 0x00))
	c.expect(f1E(0x03, 0xFF, 10, code1E["D"], 8000, 2, 0x01, 0x00, 0x02, 0x00), []byte{0x83, 0x00})
	if w := mustWords(t, sim, "D", 8000, 2); !reflect.DeepEqual(w, []uint16{1, 2}) {
		t.Fatalf("Sim.Words D8000 = %04X, want 0001 0002", w)
	}
	c.expect(f1E(0x01, 0xFF, 10, code1E["D"], 8511, 1), okReply(0x81, 0x00, 0x00))
}
