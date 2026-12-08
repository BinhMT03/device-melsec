// SPDX-License-Identifier: Apache-2.0

package blackbox

// FuzzSimHandle1E (design §4.2): arbitrary bytes into Sim.Handle on the fx3 profile, no sockets. Properties: no panic;
// a request that decodes gets a reply that decodes with mc1e.DecodeResponse; a request that does not decode gets a
// reply of one end code (2 bytes, or 4 bytes for 5BH) answering its subheader. The design's wording ("2-byte xx 50")
// covers only the subheader case: S-32 (56H) and S-39 (57H) replies are 2 bytes too, so the check accepts 50H, 56H,
// 57H and 5BH.

import (
	"testing"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

func FuzzSimHandle1E(f *testing.F) {
	sim := plcsim.New(plcsim.Options{Profile: preset(f, "fx3"), Code: slmp.Binary})
	f.Cleanup(func() { sim.Close() })

	seeds := [][]byte{
		f1E(0x00, 0xFF, 10, code1E["M"], 100, 8),                                     // V1E-01
		f1E(0x00, 0xFF, 10, code1E["M"], 100, 12),                                    // V1E-02
		f1E(0x01, 0xFF, 10, code1E["Y"], 0, 1),                                       // V1E-04
		f1E(0x01, 0xFF, 10, code1E["D"], 8000, 3),                                    // L4 D8000 x 3
		f1E(0x02, 0xFF, 10, code1E["M"], 50, 12, 0x11, 0x01, 0x00, 0x00, 0x01),       // V1E-03
		f1E(0x03, 0xFF, 10, code1E["D"], 100, 3, 0x34, 0x12, 0x76, 0x98, 0x09, 0x01), // V1E-06
		f1E(0x03, 0xFF, 10, code1E["CN"], 200, 2, 0x78, 0x56, 0x34, 0x12),            // CN200 pair
		f1E(0x01, 0x01, 10, code1E["D"], 100, 1),                                     // PC No. != FFH
		readModel(0xFF, 10),
		{0x50, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0x0C, 0x00}, // 3E prefix
		{0x06, 0xFF, 0x0A, 0x00, 0x64, 0x00, 0x00, 0x00, 0x20, 0x44, 0x01, 0x00},
		{},
	}
	for _, s := range seeds {
		f.Add(s)
		if len(s) > 1 {
			f.Add(s[:len(s)/2])
			f.Add(append(append([]byte(nil), s...), 0))
		}
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		resp, send := sim.Handle(1, in)
		if !send {
			if len(in) != 0 {
				t.Fatalf("no reply to % X", in)
			}
			return
		}
		if len(resp) < 2 || resp[0] != in[0]|0x80 {
			t.Fatalf("reply % X does not answer subheader % X", resp, in[0])
		}
		if req, err := mc1e.DecodeRequest(in); err == nil {
			if _, err := mc1e.DecodeResponse(req, resp); err != nil {
				t.Fatalf("reply % X to a decodable request does not decode: %v", resp, err)
			}
			return
		}
		switch resp[1] {
		case 0x5B:
			if len(resp) != 4 {
				t.Fatalf("5BH reply % X, want 4 bytes", resp)
			}
		case 0x50, 0x56, 0x57:
			if len(resp) != 2 {
				t.Fatalf("end code %02XH reply % X, want 2 bytes", resp[1], resp)
			}
		default:
			t.Fatalf("reply % X to an undecodable request has end code %02XH, want 50H, 56H, 57H or 5BH", resp, resp[1])
		}
	})
}
