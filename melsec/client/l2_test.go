// SPDX-License-Identifier: Apache-2.0

package client

// L2 tests: the real client against the in-process simulator melsec/plcsim over real sockets. They prove agreement
// with our reading of the manuals, not PLC behaviour (docs/design/driver.md §5).

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

type l2variant struct {
	preset string
	fam    Family
	frame  Frame
	code   slmp.DataCode
	style  slmp.Style
	tr     Transport
	model  string
}

func (v l2variant) String() string {
	return fmt.Sprintf("%s/frame%d/code%d/style%d/tr%d", v.preset, v.frame, v.code, v.style, v.tr)
}

// l2variants: iqr 3E+4E with both styles, q, l, fx5 with 3E; each binary + ASCII, TCP + UDP.
func l2variants() []l2variant {
	var out []l2variant
	add := func(p string, fam Family, frames []Frame, styles []slmp.Style, model string) {
		for _, f := range frames {
			for _, s := range styles {
				for _, c := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
					for _, tr := range []Transport{TCP, UDP} {
						out = append(out, l2variant{p, fam, f, c, s, tr, model})
					}
				}
			}
		}
	}
	add("iqr", IQR, []Frame{F3E, F4E}, []slmp.Style{slmp.StyleQL, slmp.StyleIQR}, "R04CPU")
	add("q", Q, []Frame{F3E}, []slmp.Style{slmp.StyleQL}, "Q03UDVCPU")
	add("l", L, []Frame{F3E}, []slmp.Style{slmp.StyleQL}, "L06CPU")
	add("fx5", FX5, []Frame{F3E}, []slmp.Style{slmp.StyleQL}, "FX5UCPU")
	return out
}

type l2sim struct {
	sim      *plcsim.Sim
	tcp, udp string
	dials    atomic.Int32
}

func startSim(t *testing.T, preset string, code slmp.DataCode, tweak func(*plcsim.Options)) *l2sim {
	t.Helper()
	p, err := plcsim.Preset(preset)
	if err != nil {
		t.Fatal(err)
	}
	o := plcsim.Options{Profile: p, Code: code}
	if tweak != nil {
		tweak(&o)
	}
	s := &l2sim{sim: plcsim.New(o)}
	t.Cleanup(func() { s.sim.Close() })
	ta, err := s.sim.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.tcp = ta.String()
	if preset != "fx3" {
		ua, err := s.sim.ListenUDP("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s.udp = ua.String()
	}
	return s
}

// client returns a client for v whose dials are counted.
func (s *l2sim) client(v l2variant, timeout time.Duration) *Client {
	addr := s.tcp
	if v.tr == UDP {
		addr = s.udp
	}
	return New(Config{Addr: addr, Transport: v.tr, Frame: v.frame, Family: v.fam, Code: v.code, Style: v.style,
		Route: slmp.OwnStation, Timeout: timeout, BackoffMin: time.Millisecond, BackoffMax: 4 * time.Millisecond,
		Dial: func(n, a string, to time.Duration) (net.Conn, error) {
			s.dials.Add(1)
			return net.DialTimeout(n, a, to)
		}})
}

func isOp(err error, op string) bool {
	var te *TransportError
	return errors.As(err, &te) && te.Op == op
}

// bitsWord packs bits into a word, first point in bit 0.
func bitsWord(b []bool) uint16 {
	var w uint16
	for i, x := range b {
		if x {
			w |= 1 << i
		}
	}
	return w
}

// Each preset, frame, code, style and transport: bit and word round trips, word access to a bit device, identify.
func TestL2RoundTrip(t *testing.T) {
	for _, v := range l2variants() {
		t.Run(v.String(), func(t *testing.T) {
			s := startSim(t, v.preset, v.code, nil)
			c := s.client(v, 2*time.Second)
			defer c.Close(false)

			w := []uint16{1, 0x7FFF, 0xFFFF, 0x8000}
			if err := c.WriteWords(ref("D", 100), w); err != nil {
				t.Fatal(err)
			}
			got, err := c.ReadWords(ref("D", 100), 4)
			wantWords(t, got, err, w...)
			if mem, _ := s.sim.Words("D", 100, 4); !slices.Equal(mem, w) {
				t.Errorf("sim memory %v", mem)
			}

			b := []bool{true, false, true, true, false}
			if err := c.WriteBits(ref("M", 10), b); err != nil {
				t.Fatal(err)
			}
			gb, err := c.ReadBits(ref("M", 10), 5)
			if err != nil || !slices.Equal(gb, b) {
				t.Fatalf("bits %v %v", gb, err)
			}
			if mem, _ := s.sim.Bits("M", 10, 5); !slices.Equal(mem, b) {
				t.Errorf("sim bits %v", mem)
			}

			// word units on a bit device: 16 points per word (spec/03 §3)
			pat := []bool{true, true, false, true, false, false, false, false, false, false, false, false, false, false, false, true}
			if err := s.sim.SetBits("M", 32, pat...); err != nil {
				t.Fatal(err)
			}
			got, err = c.ReadWords(ref("M", 32), 1)
			wantWords(t, got, err, bitsWord(pat))

			m, err := c.Identify()
			if err != nil || m.Name != v.model {
				t.Errorf("identify = %+v %v, want %s", m, err, v.model)
			}
		})
	}
}

// 0403 / 1402 dword points on the iQ-R long devices, both transports.
func TestL2DWord(t *testing.T) {
	for _, tr := range []Transport{TCP, UDP} {
		for _, code := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
			v := l2variant{"iqr", IQR, F3E, code, slmp.StyleIQR, tr, ""}
			t.Run(v.String(), func(t *testing.T) {
				s := startSim(t, "iqr", code, nil)
				c := s.client(v, 2*time.Second)
				defer c.Close(false)
				for _, sym := range []string{"LZ", "LTN", "LCN"} {
					if err := c.WriteDWord(ref(sym, 1), 0xCAFE0123); err != nil {
						t.Fatalf("%s: %v", sym, err)
					}
					got, err := c.ReadDWord(ref(sym, 1))
					if err != nil || got != 0xCAFE0123 {
						t.Fatalf("%s: %#x %v", sym, got, err)
					}
				}
				if mem, err := s.sim.Words("LZ", 1, 2); err != nil || mem[0] != 0x0123 || mem[1] != 0xCAFE {
					t.Errorf("low word first: %v %v", mem, err)
				}
			})
		}
	}
}

// fault runs a simulator whose OnRequest answers request i with f(i).
func faultSim(t *testing.T, v l2variant, f func(i int) plcsim.Fault) *l2sim {
	var n atomic.Int32
	return startSim(t, v.preset, v.code, func(o *plcsim.Options) {
		o.OnRequest = func(r slmp.Request) plcsim.Fault {
			if r.Command == 0x0101 { // the session's identify is not a test request (design §2.6)
				return plcsim.Fault{}
			}
			return f(int(n.Add(1)) - 1)
		}
	})
}

// Timeout rules (spec/05 §3): Drop -> timeout; 3E/TCP and UDP reconnect, 4E/TCP keeps the connection.
func TestL2TimeoutReconnect(t *testing.T) {
	for _, v := range []l2variant{
		{"iqr", IQR, F3E, slmp.Binary, slmp.StyleQL, TCP, ""},
		{"iqr", IQR, F4E, slmp.Binary, slmp.StyleQL, TCP, ""},
		{"iqr", IQR, F4E, slmp.ASCII, slmp.StyleQL, TCP, ""},
		{"iqr", IQR, F3E, slmp.Binary, slmp.StyleQL, UDP, ""},
		{"iqr", IQR, F4E, slmp.Binary, slmp.StyleQL, UDP, ""},
		{"q", Q, F3E, slmp.Binary, slmp.StyleQL, TCP, ""},
		{"l", L, F3E, slmp.ASCII, slmp.StyleQL, TCP, ""},
		{"fx5", FX5, F3E, slmp.Binary, slmp.StyleQL, TCP, ""},
		{"fx5", FX5, F3E, slmp.Binary, slmp.StyleQL, UDP, ""},
	} {
		t.Run(v.String(), func(t *testing.T) {
			s := faultSim(t, v, func(i int) plcsim.Fault { return plcsim.Fault{Drop: i == 0} })
			if err := s.sim.SetWords("D", 0, 0x1111); err != nil {
				t.Fatal(err)
			}
			c := s.client(v, 150*time.Millisecond)
			defer c.Close(false)
			if _, err := c.ReadWords(ref("D", 0), 1); !isOp(err, "timeout") {
				t.Fatalf("err = %v, want timeout", err)
			}
			got, err := c.ReadWords(ref("D", 0), 1)
			wantWords(t, got, err, 0x1111)
			want := int32(2)
			if v.frame == F4E && v.tr == TCP {
				want = 1
			}
			if s.dials.Load() != want {
				t.Errorf("dials = %d, want %d", s.dials.Load(), want)
			}
		})
	}
}

// 4E/TCP: the late answer (Delay beyond Timeout) arrives on the kept connection and is dropped by serial.
func TestL2LateAnswerDroppedBySerial(t *testing.T) {
	for _, code := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
		v := l2variant{"iqr", IQR, F4E, code, slmp.StyleQL, TCP, ""}
		t.Run(v.String(), func(t *testing.T) {
			s := faultSim(t, v, func(i int) plcsim.Fault {
				if i == 0 {
					return plcsim.Fault{Delay: 300 * time.Millisecond}
				}
				return plcsim.Fault{}
			})
			if err := s.sim.SetWords("D", 0, 0x1111, 0x2222); err != nil {
				t.Fatal(err)
			}
			c := s.client(v, 200*time.Millisecond)
			defer c.Close(false)
			if _, err := c.ReadWords(ref("D", 0), 1); !isOp(err, "timeout") {
				t.Fatalf("err = %v, want timeout", err)
			}
			got, err := c.ReadWords(ref("D", 1), 1) // the late 0x1111 must not be taken for this answer
			wantWords(t, got, err, 0x2222)
			if s.dials.Load() != 1 {
				t.Errorf("dials = %d, want 1", s.dials.Load())
			}
		})
	}
}

// Raw garbage: an error, never a panic, and the client recovers on the next command.
func TestL2RawGarbage(t *testing.T) {
	garbage := make([]byte, 64)
	for i := range garbage {
		garbage[i] = 0xFF
	}
	for _, v := range []l2variant{
		{"iqr", IQR, F3E, slmp.Binary, slmp.StyleQL, TCP, ""},
		{"iqr", IQR, F4E, slmp.ASCII, slmp.StyleQL, TCP, ""},
		{"iqr", IQR, F3E, slmp.Binary, slmp.StyleQL, UDP, ""},
		{"q", Q, F3E, slmp.ASCII, slmp.StyleQL, UDP, ""},
	} {
		t.Run(v.String(), func(t *testing.T) {
			s := faultSim(t, v, func(i int) plcsim.Fault {
				if i == 0 {
					return plcsim.Fault{Raw: garbage}
				}
				return plcsim.Fault{}
			})
			if err := s.sim.SetWords("D", 0, 0x1234); err != nil {
				t.Fatal(err)
			}
			c := s.client(v, 150*time.Millisecond)
			defer c.Close(false)
			if _, err := c.ReadWords(ref("D", 0), 1); err == nil {
				t.Fatal("garbage must fail the command")
			}
			got, err := c.ReadWords(ref("D", 0), 1)
			wantWords(t, got, err, 0x1234)
		})
	}
}

// A forced end code reaches the caller as *EndError and keeps the connection.
func TestL2EndCode(t *testing.T) {
	v := l2variant{"q", Q, F3E, slmp.Binary, slmp.StyleQL, TCP, ""}
	s := faultSim(t, v, func(i int) plcsim.Fault {
		if i == 0 {
			return plcsim.Fault{EndCode: slmp.EndAddress}
		}
		return plcsim.Fault{}
	})
	c := s.client(v, time.Second)
	defer c.Close(false)
	_, err := c.ReadWords(ref("D", 0), 1)
	var ee *EndError
	if !errors.As(err, &ee) || ee.End != slmp.EndAddress || ee.Cmd != 0x0401 {
		t.Fatalf("err = %v", err)
	}
	if _, err = c.ReadWords(ref("D", 0), 1); err != nil || s.dials.Load() != 1 {
		t.Fatalf("err %v dials %d", err, s.dials.Load())
	}
}

// The connection closed by the PLC mid-session is a read error; the next command reconnects.
func TestL2PeerClose(t *testing.T) {
	v := l2variant{"iqr", IQR, F3E, slmp.Binary, slmp.StyleQL, TCP, ""}
	s := faultSim(t, v, func(i int) plcsim.Fault { return plcsim.Fault{Close: i == 0} })
	c := s.client(v, time.Second)
	defer c.Close(false)
	if _, err := c.ReadWords(ref("D", 0), 1); !isOp(err, "read") {
		t.Fatalf("err = %v, want read error", err)
	}
	if _, err := c.ReadWords(ref("D", 0), 1); err != nil || s.dials.Load() != 2 {
		t.Fatalf("err %v dials %d", err, s.dials.Load())
	}
}

// 1E (FX3 preset): round trips, identify 15H, and the same fault rules (TCP only).
func TestL2FX3(t *testing.T) {
	newc := func(s *l2sim, to time.Duration) *Client {
		return New(Config{Addr: s.tcp, Frame: F1E, Family: FX3, Timeout: to, Timer: 16, BackoffMin: time.Millisecond,
			Dial: func(n, a string, d time.Duration) (net.Conn, error) { s.dials.Add(1); return net.DialTimeout(n, a, d) }})
	}
	t.Run("round trip", func(t *testing.T) {
		s := startSim(t, "fx3", slmp.Binary, nil)
		c := newc(s, 2*time.Second)
		defer c.Close(false)
		w := []uint16{1, 0xFFFF, 0x8000}
		if err := c.WriteWords(ref("D", 100), w); err != nil {
			t.Fatal(err)
		}
		got, err := c.ReadWords(ref("D", 100), 3)
		wantWords(t, got, err, w...)
		b := []bool{true, false, true, true, false}
		if err := c.WriteBits(ref("M", 10), b); err != nil {
			t.Fatal(err)
		}
		if gb, err := c.ReadBits(ref("M", 10), 5); err != nil || !slices.Equal(gb, b) {
			t.Fatalf("bits %v %v", gb, err)
		}
		if mem, _ := s.sim.Bits("M", 10, 5); !slices.Equal(mem, b) {
			t.Errorf("sim bits %v", mem)
		}
		pat := make([]bool, 16)
		pat[0], pat[15] = true, true
		if err := s.sim.SetBits("M", 32, pat...); err != nil {
			t.Fatal(err)
		}
		got, err = c.ReadWords(ref("M", 32), 1)
		wantWords(t, got, err, 0x8001)
		m, err := c.Identify()
		if err != nil || m.Code != 0xF3 || m.Name != "" {
			t.Errorf("identify = %+v %v, want code F3H", m, err)
		}
		if err := c.WriteDWord(ref("D", 0), 1); err == nil {
			t.Error("dword on 1E must fail")
		}
	})
	fault := func(t *testing.T, f func(i int) plcsim.Fault) (*l2sim, *Client) {
		var n atomic.Int32
		s := startSim(t, "fx3", slmp.Binary, func(o *plcsim.Options) {
			o.OnRequest1E = func(r mc1e.Request) plcsim.Fault {
				if r.Cmd == mc1e.ReadModel { // the session's identify is not a test request (design §2.6)
					return plcsim.Fault{}
				}
				return f(int(n.Add(1)) - 1)
			}
		})
		if err := s.sim.SetWords("D", 0, 0x4321); err != nil {
			t.Fatal(err)
		}
		return s, newc(s, 150*time.Millisecond)
	}
	t.Run("drop reconnects", func(t *testing.T) {
		s, c := fault(t, func(i int) plcsim.Fault { return plcsim.Fault{Drop: i == 0} })
		defer c.Close(false)
		if _, err := c.ReadWords(ref("D", 0), 1); !isOp(err, "timeout") {
			t.Fatalf("err = %v, want timeout", err)
		}
		got, err := c.ReadWords(ref("D", 0), 1)
		wantWords(t, got, err, 0x4321)
		if s.dials.Load() != 2 {
			t.Errorf("dials = %d, want 2", s.dials.Load())
		}
	})
	t.Run("raw garbage", func(t *testing.T) {
		_, c := fault(t, func(i int) plcsim.Fault {
			if i == 0 {
				return plcsim.Fault{Raw: []byte{0x99, 0x00, 0xAA, 0xBB, 0xCC}}
			}
			return plcsim.Fault{}
		})
		defer c.Close(false)
		if _, err := c.ReadWords(ref("D", 0), 1); err == nil {
			t.Fatal("garbage must fail the command")
		}
		got, err := c.ReadWords(ref("D", 0), 1)
		wantWords(t, got, err, 0x4321)
	})
	t.Run("end codes", func(t *testing.T) {
		s, c := fault(t, func(i int) plcsim.Fault {
			if i == 0 {
				return plcsim.Fault{EndCode: uint16(mc1e.EndPLC), Abnormal: mc1e.AbnMode}
			}
			return plcsim.Fault{}
		})
		defer c.Close(false)
		_, err := c.ReadWords(ref("D", 0), 1)
		var ee *EndError
		if !errors.As(err, &ee) || ee.End != 0x5B || ee.Abnormal != 0x11 {
			t.Fatalf("err = %v", err)
		}
		if _, err = c.ReadWords(ref("D", 0), 1); err != nil || s.dials.Load() != 1 {
			t.Fatalf("err %v dials %d", err, s.dials.Load())
		}
	})
}
