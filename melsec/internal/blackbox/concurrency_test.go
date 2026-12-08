// SPDX-License-Identifier: Apache-2.0

package blackbox

// Concurrency: several TCP clients write and read disjoint ranges in parallel (run with -race).

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// clientRounds runs rounds of write/read on D[base..] and M[base..] for client i. It returns an error, never
// calls testing methods, so it is safe from a goroutine.
func clientRounds(h *harness, i, rounds int) error {
	c, err := h.connect(false)
	if err != nil {
		return err
	}
	defer c.c.Close()
	base := uint32(i * 1000) //nolint:gosec // G115: small test constants
	for r := 0; r < rounds; r++ {
		val := uint16(i<<8 | r) //nolint:gosec // G115: client index and round both < 256
		w := []uint16{val, val + 1, ^val}
		wr, err := encodeReq(h.v.hdr(0), 0, slmp.StyleQL, slmp.BatchWrite{Head: dref(base), Words: w})
		if err != nil {
			return err
		}
		rep, err := c.do(wr)
		if err != nil {
			return err
		}
		if rep.EndCode != 0 {
			return fmt.Errorf("client %d round %d: write end code %04XH", i, r, rep.EndCode)
		}
		rd, err := encodeReq(h.v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: dref(base), Points: 3})
		if err != nil {
			return err
		}
		rep, err = c.do(rd)
		if err != nil {
			return err
		}
		got, err := slmp.ParseWords(rep.Data, 3, h.v.code)
		if err != nil || !slices.Equal(got, w) {
			return fmt.Errorf("client %d round %d: read %04X (%v), want %04X", i, r, got, err, w)
		}
		bits := []bool{r%2 == 0, i%2 == 0, true}
		bw, err := encodeReq(h.v.hdr(0), 0, slmp.StyleQL, slmp.BatchWrite{Head: mref(base), Bits: true, BitVals: bits})
		if err != nil {
			return err
		}
		if rep, err = c.do(bw); err != nil || rep.EndCode != 0 {
			return fmt.Errorf("client %d round %d: bit write %v %04XH", i, r, err, rep.EndCode)
		}
		br, err := encodeReq(h.v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: mref(base), Points: 3, Bits: true})
		if err != nil {
			return err
		}
		if rep, err = c.do(br); err != nil {
			return err
		}
		gb, err := slmp.ParseBits(rep.Data, 3, h.v.code)
		if err != nil || !slices.Equal(gb, bits) {
			return fmt.Errorf("client %d round %d: bit read %v (%v), want %v", i, r, gb, err, bits)
		}
	}
	return nil
}

func dref(no uint32) slmp.DeviceRef {
	dc, _ := slmp.Lookup("D")
	return slmp.DeviceRef{Dev: dc, No: no}
}

func mref(no uint32) slmp.DeviceRef {
	dc, _ := slmp.Lookup("M")
	return slmp.DeviceRef{Dev: dc, No: no}
}

func TestConcurrentClientsDisjointRanges(t *testing.T) {
	for _, p := range []string{"iqr", "q"} {
		t.Run(p, func(t *testing.T) {
			v := variant{p, slmp.Binary, slmp.Frame3E}
			h := start(t, v)
			const clients, rounds = 8, 60
			errc := make(chan error, clients)
			var wg sync.WaitGroup
			for i := 0; i < clients; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					errc <- clientRounds(h, i, rounds)
				}(i)
			}
			wg.Wait()
			close(errc)
			for err := range errc {
				if err != nil {
					t.Error(err)
				}
			}
			// the last round of every client is in memory
			for i := 0; i < clients; i++ {
				val := uint16(i<<8 | (rounds - 1)) //nolint:gosec // G115: client index and round both < 256
				got, err := h.sim.Words("D", uint32(i*1000), 3)
				if err != nil || !slices.Equal(got, []uint16{val, val + 1, ^val}) {
					t.Errorf("client %d final D range %04X (%v)", i, got, err)
				}
			}
		})
	}
}
