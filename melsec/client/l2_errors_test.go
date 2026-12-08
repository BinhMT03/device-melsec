// SPDX-License-Identifier: Apache-2.0

package client

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// L2 retry behaviour per category (design §2.5), counted from the simulator's exchange log.

func errClient3(t *testing.T, end uint16, retries int) (*l2sim, *Client) {
	t.Helper()
	s := startSim(t, "iqr", slmp.Binary, func(o *plcsim.Options) {
		o.OnRequest = func(r slmp.Request) plcsim.Fault {
			if r.Command == 0x0101 { // the session's identify succeeds; it is one more exchange in the log
				return plcsim.Fault{}
			}
			return plcsim.Fault{EndCode: end}
		}
	})
	c := New(Config{Addr: s.tcp, Frame: F3E, Family: IQR, Style: slmp.StyleIQR, Route: slmp.OwnStation, Retries: retries,
		Timeout: 2 * time.Second, BackoffMin: time.Millisecond, BackoffMax: 4 * time.Millisecond})
	t.Cleanup(func() { c.Close(false) })
	return s, c
}

func TestL2ErrAttempts(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  uint16
		cat  Category
		want int // requests seen with Retries=3
	}{
		{"transient", 0xC0B2, CatTransient, 4},
		{"plc timeout", 0xC05E, CatPLCTimeout, 2},
		{"request", 0xC056, CatRequest, 1},
		{"write refused", 0x4033, CatWriteRefused, 1},
		{"routing", 0xC842, CatRouting, 1},
		{"unknown", 0xBEEF, CatUnknown, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := errClient3(t, tc.end, 3)
			_, err := c.ReadWords(ref("D", 0), 1)
			if got := Classify(err); got != tc.cat {
				t.Fatalf("category %v (%v), want %v", got, err, tc.cat)
			}
			if n := len(s.sim.Log()) - 1; n != tc.want { // minus the session's 0101
				t.Errorf("attempts = %d, want %d", n, tc.want)
			}
		})
	}
}

func TestL2Err1E(t *testing.T) {
	for _, tc := range []struct {
		name    string
		end, ab byte
		want    int
	}{
		{"abnormal 11H retried", 0x5B, 0x11, 3},
		{"57H not retried", 0x57, 0, 1},
		{"60H retried once", 0x60, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startSim(t, "fx3", slmp.Binary, func(o *plcsim.Options) {
				o.OnRequest1E = func(r mc1e.Request) plcsim.Fault {
					if r.Cmd == mc1e.ReadModel { // the session's 15H succeeds; it is one more exchange in the log
						return plcsim.Fault{}
					}
					return plcsim.Fault{EndCode: uint16(tc.end), Abnormal: tc.ab}
				}
			})
			c := New(Config{Addr: s.tcp, Frame: F1E, Family: FX3, Timeout: 2 * time.Second, Timer: 16, Retries: 2,
				BackoffMin: time.Millisecond})
			defer c.Close(false)
			if _, err := c.ReadWords(ref("D", 0), 1); err == nil {
				t.Fatal("want error")
			}
			if n := len(s.sim.Log()) - 1; n != tc.want { // minus the session's 15H
				t.Errorf("attempts = %d, want %d", n, tc.want)
			}
		})
	}
}

// A dial to a closed port reports OnState(false) once per failed dial.
func TestL2ErrDialClosedPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	var downs, ups atomic.Int32
	c := New(Config{Addr: addr, Frame: F3E, Family: IQR, Route: slmp.OwnStation, Timeout: time.Second,
		BackoffMin: time.Millisecond, BackoffMax: time.Millisecond,
		OnState: func(up bool, _ error) {
			if up {
				ups.Add(1)
			} else {
				downs.Add(1)
			}
		}})
	for i := 1; i <= 2; i++ {
		time.Sleep(5 * time.Millisecond) // let the reconnect backoff pass
		if _, err := c.ReadWords(ref("D", 0), 1); !isOp(err, "dial") {
			t.Fatalf("err = %v, want dial error", err)
		}
		if downs.Load() != int32(i) || ups.Load() != 0 {
			t.Errorf("after dial %d: downs %d ups %d", i, downs.Load(), ups.Load())
		}
	}
}
