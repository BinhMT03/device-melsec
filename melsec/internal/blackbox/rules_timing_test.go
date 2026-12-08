// SPDX-License-Identifier: Apache-2.0

package blackbox

// Rules S-23 (monitoring timer) and S-28 (UDP request while one is in progress). Timing checks use wide bounds.

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// S-23: HonourTimer (iQ-R only), Timer != 0 and injected delay > Timer x 250 ms -> C05EH at Timer x 250 ms.
// Other families do not honour the timer and answer after the delay.
func TestS23_MonitoringTimerPerFamily(t *testing.T) {
	const delay = time.Second
	for _, p := range presets {
		t.Run(p, func(t *testing.T) {
			v := variant{p, slmp.Binary, slmp.Frame3E}
			h := start(t, v, func(o *plcsim.Options) {
				o.OnRequest = func(r slmp.Request) plcsim.Fault {
					if r.Command == 0x0401 {
						return plcsim.Fault{Delay: delay}
					}
					return plcsim.Fault{}
				}
			})
			tc := h.dial(t, false)
			tc.to = 5 * time.Second
			rd := req(t, v.hdr(0), 2, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}) // 500 ms
			t0 := time.Now()
			r := tc.call(rd)
			el := time.Since(t0)
			if p == "iqr" {
				wantEnd(t, r, 0xC05E)
				if el < 400*time.Millisecond || el >= delay {
					t.Fatalf("C05EH after %v, want about 500 ms (the timer), not the full delay", el)
				}
			} else {
				wantEnd(t, r, 0)
				if el < delay-100*time.Millisecond {
					t.Fatalf("reply after %v, want after the %v delay", el, delay)
				}
			}
		})
	}
}

// S-23 controls: Timer 0 (unlimited) and a delay inside the timer are answered normally on every family.
func TestS23_TimerControls(t *testing.T) {
	cases := []struct {
		name  string
		delay time.Duration
		timer uint16
	}{
		{"timer 0 unlimited", time.Second, 0},
		{"delay inside timer", 300 * time.Millisecond, 2},
	}
	for _, p := range presets {
		for _, c := range cases {
			t.Run(p+"/"+c.name, func(t *testing.T) {
				v := variant{p, slmp.Binary, slmp.Frame3E}
				h := start(t, v, func(o *plcsim.Options) {
					o.OnRequest = func(r slmp.Request) plcsim.Fault {
						return plcsim.Fault{Delay: c.delay}
					}
				})
				tc := h.dial(t, false)
				tc.to = 5 * time.Second
				rd := req(t, v.hdr(0), c.timer, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1})
				wantEnd(t, tc.call(rd), 0)
			})
		}
	}
}

// S-28: UDP request while one is in progress: q/l/fx5 discard it; iQ-R queues it and answers in order.
func TestS28_UDPRequestWhileBusy(t *testing.T) {
	for _, p := range presets {
		t.Run(p, func(t *testing.T) {
			v := variant{p, slmp.Binary, slmp.Frame3E}
			var calls atomic.Int32
			h := start(t, v, func(o *plcsim.Options) {
				o.OnRequest = func(r slmp.Request) plcsim.Fault {
					if calls.Add(1) == 1 {
						return plcsim.Fault{Delay: 800 * time.Millisecond} // keeps the first request in progress
					}
					return plcsim.Fault{}
				}
			})
			if err := h.sim.SetWords("D", 100, 0x1111); err != nil {
				t.Fatal(err)
			}
			if err := h.sim.SetWords("D", 200, 0x2222); err != nil {
				t.Fatal(err)
			}
			a := h.dial(t, true)
			b := h.dial(t, true)
			a.send(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1}))
			time.Sleep(100 * time.Millisecond)
			b.send(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 200), Points: 1}))

			// the first request is answered on its own socket
			ra, err := a.recv()
			if err != nil {
				t.Fatal(err)
			}
			rr, err := slmp.DecodeResponse(ra)
			if err != nil {
				t.Fatal(err)
			}
			wantEnd(t, rr, 0)
			if got := words(t, rr.Data, 1, slmp.Binary); got[0] != 0x1111 {
				t.Fatalf("first reply %04XH, want 1111H", got[0])
			}
			if p == "iqr" {
				// iQ-R queues the second request and answers it after the first
				rb, err := b.recv()
				if err != nil {
					t.Fatalf("iQ-R: queued request not answered: %v", err)
				}
				r2, err := slmp.DecodeResponse(rb)
				if err != nil {
					t.Fatal(err)
				}
				wantEnd(t, r2, 0)
				if got := words(t, r2.Data, 1, slmp.Binary); got[0] != 0x2222 {
					t.Fatalf("queued reply %04XH, want 2222H", got[0])
				}
				return
			}
			if !b.silent(300 * time.Millisecond) {
				t.Fatal("second UDP request answered while the first was in progress, want discard")
			}
		})
	}
}
