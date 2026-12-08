// SPDX-License-Identifier: Apache-2.0

package blackbox

// FuzzSimHandle (design §4.2): arbitrary bytes into the transport-free simulator core. Property: no panic, and any
// reply that is sent decodes with slmp.DecodeResponse.

import (
	"testing"

	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

func FuzzSimHandle(f *testing.F) {
	type sv struct {
		v   variant
		sim *plcsim.Sim
	}
	var sims []sv
	for i, v := range variants(f) {
		prof := preset(f, v.preset)
		o := plcsim.Options{Profile: prof, Code: v.code, Password: pwOf(prof.PwLen[0], '1')}
		s := plcsim.New(o)
		if i%2 == 1 {
			s.SetRun(true, false) // refuse writes in RUN on half of the ports
		}
		sims = append(sims, sv{v, s})
		f.Cleanup(func() { s.Close() })
	}

	// seeds: valid requests of each command for each port, plus truncated and length-extended copies
	for _, x := range sims {
		v := x.v
		prof := preset(f, v.preset)
		pw := pwOf(prof.PwLen[0], '1')
		bodies := []slmp.Body{
			slmp.BatchRead{Head: devRef(f, "D", 100), Points: 3},
			slmp.BatchRead{Head: devRef(f, "M", 300), Points: 5, Bits: true},
			slmp.BatchWrite{Head: devRef(f, "D", 100), Words: []uint16{1, 2}},
			slmp.BatchWrite{Head: devRef(f, "M", 300), Bits: true, BitVals: []bool{true, false}},
			slmp.RandomRead{Words: []slmp.DeviceRef{devRef(f, "D", 1)}, DWords: []slmp.DeviceRef{devRef(f, "D", 4)}},
			slmp.RandomWriteBits{Points: []slmp.BitPoint{{Dev: devRef(f, "M", 1), On: true}}},
			slmp.RandomWriteWords{Words: []slmp.WordPoint{{Dev: devRef(f, "D", 1), Val: 9}}},
			slmp.ReadTypeName{},
			slmp.RemotePassword{Lock: false, Password: pw},
			slmp.RemotePassword{Lock: true, Password: pw},
		}
		for _, b := range bodies {
			for _, fr := range prof.Frames {
				h := slmp.Header{Frame: fr, Code: v.code, Serial: 5, Route: slmp.OwnStation}
				r, err := slmp.NewRequest(h, 2, slmp.StyleQL, b)
				if err != nil {
					f.Fatal(err)
				}
				enc, err := slmp.EncodeRequest(r)
				if err != nil {
					f.Fatal(err)
				}
				f.Add(enc)
				f.Add(enc[:len(enc)/2])
				f.Add(append(append([]byte(nil), enc...), 0))
			}
		}
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		for _, x := range sims {
			resp, send := x.sim.Handle(1, in)
			if !send {
				continue
			}
			if _, err := slmp.DecodeResponse(resp); err != nil {
				t.Fatalf("%s: reply % X does not decode: %v", x.v, resp, err)
			}
		}
	})
}
