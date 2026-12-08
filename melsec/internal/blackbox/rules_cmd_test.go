// SPDX-License-Identifier: Apache-2.0

package blackbox

// Rules S-07..S-18 and S-29 (design §3.3): command, device and point-count checks, RUN gate, type name.

import (
	"testing"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// S-07: unknown or out-of-v1 command/subcommand, or a style the profile does not offer -> C059H.
func TestS07_UnknownCommandOrStyleC059(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			hd := v.hdr(0)
			br := slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}
			data := bodyBytes(t, br, v.code, slmp.StyleQL)
			wantEnd(t, tc.call(rawReq(t, hd, 0, 0x0619, 0x0000, nil)), 0xC059)  // loopback, not in v1
			wantEnd(t, tc.call(rawReq(t, hd, 0, 0x1234, 0x0000, nil)), 0xC059)  // unknown command
			wantEnd(t, tc.call(rawReq(t, hd, 0, 0x0401, 0x0005, data)), 0xC059) // unknown subcommand
			want := uint16(0xC059)
			if v.preset == "iqr" {
				want = 0 // iQ-R offers the IQR style (0002/0003)
			}
			wantEnd(t, tc.call(req(t, hd, 0, slmp.StyleIQR, br)), want)
		})
	}
}

// S-08: device code unknown to the codec -> C05CH.
func TestS08_UnknownDeviceCodeC05C(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			var data []byte
			if v.code == slmp.Binary {
				data = []byte{100, 0, 0, 0xFE, 1, 0} // D100 with code 0xFE, 1 point
				if _, _, err := slmp.ParseDevice(data[:4], v.code, slmp.StyleQL); err == nil {
					t.Fatal("precondition: code 0xFE is known to the codec")
				}
			} else {
				data = []byte("ZZ0001000001")
				if _, _, err := slmp.ParseDevice(data[:8], v.code, slmp.StyleQL); err == nil {
					t.Fatal("precondition: code ZZ is known to the codec")
				}
			}
			wantEnd(t, tc.call(rawReq(t, v.hdr(0), 0, 0x0401, 0x0000, data)), 0xC05C)
			_ = h
		})
	}
}

// S-09: device not in the profile -> 4030H. FX5 lacks V, DX, DY and ZR (spec/04 §4, FX5 column). The iQ-R-only
// symbols need subcommand 0002/0003, which q/l/fx5 do not offer, so S-07 answers first with C059H (§3.3 order).
func TestS09_DeviceNotInProfile4030(t *testing.T) {
	qlAbsent := map[string][]string{"fx5": {"V", "DX", "DY", "ZR"}}
	iqrOnly := []string{"LTN", "LCN", "LZ", "RD"}
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			for _, sym := range qlAbsent[v.preset] {
				rd := req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, sym, 0), Points: 4})
				wantEnd(t, tc.call(rd), 0x4030)
				wr := req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchWrite{Head: devRef(t, sym, 0), Words: []uint16{1, 2, 3, 4}})
				wantEnd(t, tc.call(wr), 0x4030)
			}
			if v.preset == "iqr" {
				wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleIQR, slmp.BatchRead{Head: devRef(t, "LTN", 0), Points: 4})), 0)
				return
			}
			for _, sym := range iqrOnly {
				rd := req(t, v.hdr(0), 0, slmp.StyleIQR, slmp.BatchRead{Head: devRef(t, sym, 0), Points: 4})
				wantEnd(t, tc.call(rd), 0xC059)
			}
		})
	}
}

// S-10: device excluded for the command -> C05BH (iQ-R only: the excluded symbols exist there).
func TestS10_DeviceExcludedForCommandC05B(t *testing.T) {
	for _, v := range variants(t) {
		if v.preset != "iqr" {
			continue
		}
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			hd := v.hdr(0)
			cases := []struct {
				name string
				body slmp.Body
			}{
				{"0401 bit LTS", slmp.BatchRead{Head: devRef(t, "LTS", 0), Points: 1, Bits: true}},
				{"0401 word LSTC", slmp.BatchRead{Head: devRef(t, "LSTC", 0), Points: 1}},
				{"0401 word LZ", slmp.BatchRead{Head: devRef(t, "LZ", 0), Points: 2}},
				{"1401 bit LTC", slmp.BatchWrite{Head: devRef(t, "LTC", 0), Bits: true, BitVals: []bool{true}}},
				{"1401 word LTN", slmp.BatchWrite{Head: devRef(t, "LTN", 0), Words: []uint16{1, 2, 3, 4}}},
				{"1401 word LZ", slmp.BatchWrite{Head: devRef(t, "LZ", 0), Words: []uint16{1, 2}}},
				{"0403 word LTS", slmp.RandomRead{Words: []slmp.DeviceRef{devRef(t, "LTS", 0)}}},
				{"0403 word LCS", slmp.RandomRead{Words: []slmp.DeviceRef{devRef(t, "LCS", 0)}}},
				{"0403 word LCC", slmp.RandomRead{Words: []slmp.DeviceRef{devRef(t, "LCC", 0)}}},
			}
			for _, c := range cases {
				r := tc.call(req(t, hd, 0, slmp.StyleIQR, c.body))
				if r.EndCode != 0xC05B {
					t.Fatalf("%s: end code %04XH, want C05BH", c.name, r.EndCode)
				}
			}
			wantEnd(t, tc.call(req(t, hd, 0, slmp.StyleIQR, slmp.BatchRead{Head: devRef(t, "LTN", 0), Points: 4})), 0) // control
		})
	}
}

// S-11: iQ-R only: TS/TC/STS/STC/CS/CC in 0403 or 1402 word units -> 4032H. Other families: not rejected.
func TestS11_BitDevicesWordUnitIQROnly4032(t *testing.T) {
	syms := []string{"TS", "TC", "STS", "STC", "CS", "CC"}
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			want := uint16(0)
			if v.preset == "iqr" {
				want = 0x4032
			}
			for _, s := range syms {
				wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
					slmp.RandomRead{Words: []slmp.DeviceRef{devRef(t, s, 0)}})), want)
				wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
					slmp.RandomWriteWords{Words: []slmp.WordPoint{{Dev: devRef(t, s, 0), Val: 1}}})), want)
			}
		})
	}
}

// S-12: bit units on a word device -> C05CH.
func TestS12_BitUnitsOnWordDeviceC05C(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1, Bits: true})), 0xC05C)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "D", 100), Bits: true, BitVals: []bool{true}})), 0xC05C)
		})
	}
}

// S-13: word points 0 or over the limit -> C051H; LCN writes not in 2-word units -> C051H.
func TestS13_WordPointLimitC051(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			lim := slmp.LimitsFor(h.prof.Family, slmp.StyleQL, v.code)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "D", 100), Points: 0})), 0xC051)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "D", 100), Points: uint16(lim.ReadWords + 1)})), 0xC051) //nolint:gosec // G115: profile limit + 1 fits 16 bits
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "D", 100)})), 0xC051)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "D", 100), Words: make([]uint16, lim.WriteWords+1)})), 0xC051)
			if v.preset == "iqr" {
				wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleIQR,
					slmp.BatchWrite{Head: devRef(t, "LCN", 0), Words: []uint16{1, 2, 3}})), 0xC051)
				wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleIQR,
					slmp.BatchWrite{Head: devRef(t, "LCN", 0), Words: []uint16{1, 2}})), 0)
			}
		})
	}
}

// S-14: bit points 0 or over the limit -> C052H.
func TestS14_BitPointLimitC052(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			lim := slmp.LimitsFor(h.prof.Family, slmp.StyleQL, v.code)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "M", 100), Points: 0, Bits: true})), 0xC052)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "M", 100), Points: uint16(lim.ReadBits + 1), Bits: true})), 0xC052) //nolint:gosec // G115: profile limit + 1 fits 16 bits
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "M", 100), Bits: true})), 0xC052)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "M", 100), Bits: true, BitVals: make([]bool, lim.WriteBits+1)})), 0xC052)
		})
	}
}

// S-15: 1402 bit points over limit -> C053H; 0403 or 1402 word+dword over limit -> C054H.
func TestS15_RandomPointLimitC053C054(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			lim := slmp.LimitsFor(h.prof.Family, slmp.StyleQL, v.code)
			bits := make([]slmp.BitPoint, lim.RandomWriteBits+1)
			for i := range bits {
				bits[i] = slmp.BitPoint{Dev: devRef(t, "M", uint32(i)), On: true}
			}
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.RandomWriteBits{Points: bits})), 0xC053)

			refs := make([]slmp.DeviceRef, lim.RandomRead+1)
			for i := range refs {
				refs[i] = devRef(t, "D", uint32(i))
			}
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.RandomRead{Words: refs})), 0xC054)

			if lim.RandomWriteWordW == 0 {
				t.Fatal("limits: RandomWriteWordW is zero")
			}
			nw := lim.RandomWriteWordCost/lim.RandomWriteWordW + 1
			wps := make([]slmp.WordPoint, nw)
			for i := range wps {
				wps[i] = slmp.WordPoint{Dev: devRef(t, "D", uint32(i)), Val: 1}
			}
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.RandomWriteWords{Words: wps})), 0xC054)

			if lim.RandomWriteWordCost > 0 && lim.RandomWriteDWordW > 0 {
				nd := lim.RandomWriteWordCost/lim.RandomWriteDWordW + 1
				dps := make([]slmp.DWordPoint, nd)
				for i := range dps {
					dps[i] = slmp.DWordPoint{Dev: devRef(t, "D", uint32(2*i)), Val: 1}
				}
				wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.RandomWriteWords{DWords: dps})), 0xC054)
			}
		})
	}
}

// S-16: iQ-R only: LTN/LSTN 0401 points not a multiple of 4 -> C051H.
func TestS16_LongTimerPointsMultipleOf4C051(t *testing.T) {
	for _, v := range variants(t) {
		if v.preset != "iqr" {
			continue
		}
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleIQR,
				slmp.BatchRead{Head: devRef(t, "LTN", 0), Points: 3})), 0xC051)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleIQR,
				slmp.BatchRead{Head: devRef(t, "LSTN", 0), Points: 2})), 0xC051)
			r := tc.call(req(t, v.hdr(0), 0, slmp.StyleIQR,
				slmp.BatchRead{Head: devRef(t, "LTN", 0), Points: 4}))
			wantEnd(t, r, 0)
			// the 0401 point count is in words for LTN/LSTN: 4 words = one long timer point [spec/03 §2, SLMP §5.2 p.47]
			if got := words(t, r.Data, 4, v.code); len(got) != 4 {
				t.Fatalf("4 words requested, %d returned", len(got))
			}
		})
	}
}

// S-17: head + points beyond the profile memory -> C056H.
func TestS17_BeyondMemoryC056(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			nd := uint32(h.prof.Devices["D"]) //nolint:gosec // G115: profile memory size fits 32 bits
			nm := uint32(h.prof.Devices["M"]) //nolint:gosec // G115: profile memory size fits 32 bits
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "D", nd-2), Points: 2})), 0) // control: last two words
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "D", nd-1), Points: 2})), 0xC056)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "D", nd-1), Words: []uint16{1, 2}})), 0xC056)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "M", nm-2), Points: 4, Bits: true})), 0xC056)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchRead{Head: devRef(t, "M", nm-16), Points: 2})), 0xC056) // two words of bits past the end
		})
	}
}

// S-18: 1401/1402 while RUN and online change disabled -> RunWriteEnd (0055H); reads still work.
func TestS18_WriteInRunEnd0055(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			h.sim.SetRun(true, false)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "D", 100), Words: []uint16{7}})), 0x0055)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "M", 10), Bits: true, BitVals: []bool{true}})), 0x0055)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.RandomWriteWords{Words: []slmp.WordPoint{{Dev: devRef(t, "D", 100), Val: 7}}})), 0x0055)
			r := tc.call(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}))
			wantEnd(t, r, 0)
			if got := words(t, r.Data, 1, v.code); got[0] != 0 {
				t.Fatalf("refused write changed memory to %04XH", got[0])
			}
			h.sim.SetRun(true, true)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "D", 100), Words: []uint16{7}})), 0)
		})
	}
}

// S-29: 0101 answers the model name and code of the preset.
func TestS29_TypeNameByPreset(t *testing.T) {
	want := map[string]slmp.TypeName{
		"iqr": {Name: "R04CPU", Code: 0x4800},
		"q":   {Name: "Q03UDVCPU", Code: 0x0366},
		"l":   {Name: "L06CPU", Code: 0x0544},
		"fx5": {Name: "FX5UCPU", Code: 0x0000},
	}
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h := start(t, v)
			tc := h.dial(t, false)
			r := tc.call(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.ReadTypeName{}))
			wantEnd(t, r, 0)
			tn, err := slmp.ParseTypeName(r.Data, v.code)
			if err != nil {
				t.Fatal(err)
			}
			if tn != want[v.preset] {
				t.Fatalf("type name %+v, want %+v", tn, want[v.preset])
			}
		})
	}
}
