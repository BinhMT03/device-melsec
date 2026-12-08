// SPDX-License-Identifier: Apache-2.0

package mc1e

import (
	"bytes"
	"testing"
)

// L4 log 2026-11-26: FX3U + FX3U-ENET-ADP responses, decode
// only. These are bench observations, not manual vectors.
func TestL4Decode(t *testing.T) {
	zero := func(n int) []byte { return make([]byte, n) }
	for _, c := range []struct {
		name string
		req  Request
		resp []byte
		end  byte
		abn  byte
		data []byte
	}{
		{"81 57", Request{Cmd: ReadWords, Points: 65}, hx(t, "81 57"), 0x57, 0, nil},
		{"81 58", Request{Cmd: ReadWords, Points: 1}, hx(t, "81 58"), 0x58, 0, nil},
		{"81 5B 10 00", Request{Cmd: ReadWords, Points: 1}, hx(t, "81 5B 10 00"), 0x5B, 0x10, nil},
		{"D0 50", Request{Cmd: Command(0x50)}, hx(t, "D0 50"), 0x50, 0, nil},
		{"D4 50", Request{Cmd: Command(0x54)}, hx(t, "D4 50"), 0x50, 0, nil},
		{"B5 50", Request{Cmd: Command(0x35)}, hx(t, "B5 50"), 0x50, 0, nil},
		{"D8000 x 3", Request{Cmd: ReadWords, Points: 3}, hx(t, "81 00 C8 00 FB 5E 08 00"), 0, 0, hx(t, "C8 00 FB 5E 08 00")},
		{"D0 x 4", Request{Cmd: ReadWords, Points: 4}, append(hx(t, "81 00"), zero(8)...), 0, 0, zero(8)},
		{"M100 x 12", Request{Cmd: ReadBits, Points: 12}, append(hx(t, "80 00"), zero(6)...), 0, 0, zero(6)},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, err := ResponseLen(c.req, c.resp[:2])
			if err != nil || n != len(c.resp) {
				t.Fatalf("ResponseLen = %d, %v; want %d", n, err, len(c.resp))
			}
			r, err := DecodeResponse(c.req, c.resp)
			if err != nil || r.End != c.end || r.Abnormal != c.abn || !bytes.Equal(r.Data, c.data) {
				t.Fatalf("DecodeResponse = %+v, %v", r, err)
			}
		})
	}
}
