// SPDX-License-Identifier: Apache-2.0

package blackbox

// Integration over real sockets: write via 1401/1402, read back via 0401/0403, over TCP and UDP, binary and ASCII,
// 3E and 4E (iQ-R serves both frames; fx5 3E only). Values are checked on the wire and with Words/Bits.

import (
	"slices"
	"testing"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

func TestIntegrationRoundTrip(t *testing.T) {
	for _, v := range variants(t) {
		for _, proto := range []string{"tcp", "udp"} {
			t.Run(v.String()+"/"+proto, func(t *testing.T) {
				h := start(t, v)
				c := h.dial(t, proto == "udp")
				hd := v.hdr(7)
				code := v.code
				qs := slmp.StyleQL

				// word units on D: 1401 then 0401
				w := []uint16{0x1111, 0xABCD, 0x0001}
				wantEnd(t, c.call(req(t, hd, 0, qs, slmp.BatchWrite{Head: devRef(t, "D", 100), Words: w})), 0)
				if got, err := h.sim.Words("D", 100, 3); err != nil || !slices.Equal(got, w) {
					t.Fatalf("memory D100: %v %04X, want %04X", err, got, w)
				}
				r := c.call(req(t, hd, 0, qs, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 3}))
				wantEnd(t, r, 0)
				if got := words(t, r.Data, 3, code); !slices.Equal(got, w) {
					t.Fatalf("0401 D100 read %04X, want %04X", got, w)
				}

				// bit units on M (1401 bit, 0401 bit), then word units of the same points (bit 0 = head)
				bits := []bool{true, false, true, true, false}
				wantEnd(t, c.call(req(t, hd, 0, qs, slmp.BatchWrite{Head: devRef(t, "M", 300), Bits: true, BitVals: bits})), 0)
				if got, err := h.sim.Bits("M", 300, 5); err != nil || !slices.Equal(got, bits) {
					t.Fatalf("memory M300 bits: %v %v, want %v", err, got, bits)
				}
				r = c.call(req(t, hd, 0, qs, slmp.BatchRead{Head: devRef(t, "M", 300), Points: 5, Bits: true}))
				wantEnd(t, r, 0)
				if got := bitsOf(t, r.Data, 5, code); !slices.Equal(got, bits) {
					t.Fatalf("0401 bit read %v, want %v", got, bits)
				}
				r = c.call(req(t, hd, 0, qs, slmp.BatchRead{Head: devRef(t, "M", 300), Points: 1}))
				wantEnd(t, r, 0)
				if got := words(t, r.Data, 1, code); got[0] != 0x000D { // bits 0,2,3 set: 1+4+8
					t.Fatalf("0401 word read of M300 = %04XH, want 000DH", got[0])
				}

				// X and Y: bit writes on X, word-unit write on Y (0x00A5 = bits 0,2,5,7)
				xb := []bool{true, true, false}
				wantEnd(t, c.call(req(t, hd, 0, qs, slmp.BatchWrite{Head: devRef(t, "X", 0x10), Bits: true, BitVals: xb})), 0)
				if got, err := h.sim.Bits("X", 0x10, 3); err != nil || !slices.Equal(got, xb) {
					t.Fatalf("memory X10 bits: %v %v", err, got)
				}
				wantEnd(t, c.call(req(t, hd, 0, qs, slmp.BatchWrite{Head: devRef(t, "Y", 0x20), Words: []uint16{0x00A5}})), 0)
				var yb []bool
				for i := 0; i < 16; i++ {
					yb = append(yb, (0x00A5>>i)&1 == 1)
				}
				if got, err := h.sim.Bits("Y", 0x20, 16); err != nil || !slices.Equal(got, yb) {
					t.Fatalf("memory Y20 bits: %v %v, want %v", err, got, yb)
				}
				r = c.call(req(t, hd, 0, qs, slmp.BatchRead{Head: devRef(t, "Y", 0x20), Points: 16, Bits: true}))
				wantEnd(t, r, 0)
				if got := bitsOf(t, r.Data, 16, code); !slices.Equal(got, yb) {
					t.Fatalf("0401 Y20 bit read %v, want %v", got, yb)
				}

				// 1402 word + double word (low word first), read back with 0403
				wantEnd(t, c.call(req(t, hd, 0, qs, slmp.RandomWriteWords{
					Words:  []slmp.WordPoint{{Dev: devRef(t, "D", 200), Val: 0x0102}},
					DWords: []slmp.DWordPoint{{Dev: devRef(t, "D", 202), Val: 0x12345678}},
				})), 0)
				if got, err := h.sim.Words("D", 202, 2); err != nil || !slices.Equal(got, []uint16{0x5678, 0x1234}) {
					t.Fatalf("memory D202 dword: %v %04X", err, got)
				}
				r = c.call(req(t, hd, 0, qs, slmp.RandomRead{
					Words:  []slmp.DeviceRef{devRef(t, "D", 200)},
					DWords: []slmp.DeviceRef{devRef(t, "D", 202)},
				}))
				wantEnd(t, r, 0)
				w16, d32, err := slmp.ParseRandomRead(r.Data, 1, 1, code)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(w16, []uint16{0x0102}) || !slices.Equal(d32, []uint32{0x12345678}) {
					t.Fatalf("0403 read word %04X dword %08X, want 0102 and 12345678", w16, d32)
				}

				// 1402 bit units, read back with 0401
				wantEnd(t, c.call(req(t, hd, 0, qs, slmp.RandomWriteBits{Points: []slmp.BitPoint{
					{Dev: devRef(t, "M", 400), On: true},
					{Dev: devRef(t, "M", 401), On: false},
					{Dev: devRef(t, "M", 402), On: true},
				}})), 0)
				r = c.call(req(t, hd, 0, qs, slmp.BatchRead{Head: devRef(t, "M", 400), Points: 3, Bits: true}))
				wantEnd(t, r, 0)
				if got := bitsOf(t, r.Data, 3, code); !slices.Equal(got, []bool{true, false, true}) {
					t.Fatalf("1402 bits read back %v, want [true false true]", got)
				}
			})
		}
	}
}

// TCP reassembly (REQ-03): a request arriving one byte per write is reassembled by the simulator.
func TestTCPOneByteWritesReassembled(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			c := h.dial(t, false)
			w := []uint16{0x4242}
			wr := req(t, v.hdr(3), 0, slmp.StyleQL, slmp.BatchWrite{Head: devRef(t, "D", 700), Words: w})
			for _, b := range wr {
				if _, err := c.c.Write([]byte{b}); err != nil {
					t.Fatal(err)
				}
			}
			b, err := c.recv() // reply to the write
			if err != nil {
				t.Fatal(err)
			}
			wr1, err := slmp.DecodeResponse(b)
			if err != nil {
				t.Fatal(err)
			}
			wantEnd(t, wr1, 0)
			r := c.call(req(t, v.hdr(4), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 700), Points: 1}))
			wantEnd(t, r, 0)
			if got := words(t, r.Data, 1, v.code); got[0] != 0x4242 {
				t.Fatalf("read after one-byte write gave %04XH, want 4242H", got[0])
			}
			if got, err := h.sim.Words("D", 700, 1); err != nil || got[0] != 0x4242 {
				t.Fatalf("memory after one-byte write: %v %04X", err, got)
			}
		})
	}
}
