// SPDX-License-Identifier: Apache-2.0

package client

// L2 tests of the session policy against melsec/plcsim (design §2.6): they prove agreement with our reading of the
// manuals, not PLC behaviour. The iQ-R lockout timing (6th failure waits, spec/05 §7) is NEEDS-HW-TEST.

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// sessCfg is a client config for preset's family against s, with a state recorder and a capturing logger.
func sessCfg(s *l2sim, fam Family, code slmp.DataCode) (Config, *stateRec, *logCap) {
	rec, lg := &stateRec{}, &logCap{}
	cfg := Config{Addr: s.tcp, Frame: F3E, Family: fam, Code: code, Route: slmp.OwnStation, Timeout: 2 * time.Second,
		BackoffMin: time.Millisecond, BackoffMax: 4 * time.Millisecond, Log: lg, OnState: rec.on,
		Dial: func(n, a string, to time.Duration) (net.Conn, error) {
			s.dials.Add(1)
			return net.DialTimeout(n, a, to)
		}}
	if fam == FX3 {
		cfg.Frame, cfg.Timer = F1E, 16
	}
	return cfg, rec, lg
}

// cmds lists the command of every request the simulator logged (3E: command, 1E: command byte).
func cmds(t *testing.T, s *l2sim) []uint16 {
	t.Helper()
	var out []uint16
	for _, e := range s.sim.Log() {
		if r, err := slmp.DecodeRequest(e.Req); err == nil {
			out = append(out, r.Command)
		} else if r, err := mc1e.DecodeRequest(e.Req); err == nil {
			out = append(out, uint16(r.Cmd))
		} else {
			t.Fatalf("undecodable request % X", e.Req)
		}
	}
	return out
}

func count(c []uint16, v uint16) int {
	n := 0
	for _, x := range c {
		if x == v {
			n++
		}
	}
	return n
}

func pwFor(f Family) string {
	if f == Q || f == L {
		return pwShort
	}
	return pwLong
}

// 0101 on iqr/q/l/fx5 and 15H on fx3 leave the client UP and log the model; with a password the sequence on
// the wire is 1630, 0101 (spec/05 §5a step 2, §5).
func TestL2SessionIdentifyPerFamily(t *testing.T) {
	for _, tc := range []struct {
		preset string
		fam    Family
		log    string
	}{
		{"iqr", IQR, "model=R04CPU code="}, {"q", Q, "model=Q03UDVCPU code="}, {"l", L, "model=L06CPU code="},
		{"fx5", FX5, "model=FX5UCPU code="}, {"fx3", FX3, "model= code=00F3"},
	} {
		for _, withPw := range []bool{false, true} {
			if withPw && tc.fam == FX3 {
				continue // FX3 rejects a password at parse time (spec/06 §2.1)
			}
			t.Run(fmt.Sprintf("%s/pw=%v", tc.preset, withPw), func(t *testing.T) {
				s := startSim(t, tc.preset, slmp.Binary, func(o *plcsim.Options) {
					if withPw {
						o.Password = pwFor(tc.fam)
					}
				})
				cfg, rec, lg := sessCfg(s, tc.fam, slmp.Binary)
				if withPw {
					cfg.Password = func() (string, error) { return pwFor(tc.fam), nil }
				}
				c := New(cfg)
				defer c.Close(false)
				if _, err := c.ReadWords(ref("D", 0), 1); err != nil {
					t.Fatal(err)
				}
				if fmt.Sprint(rec.states()) != "[true]" {
					t.Errorf("states %v", rec.states())
				}
				if len(lg.grep("INFO melsec "+cfg.Addr+": "+tc.log)) != 1 {
					t.Errorf("model log line missing: %s", lg.text())
				}
				want := []uint16{0x0101, 0x0401}
				switch {
				case tc.fam == FX3:
					want = []uint16{0x15, 0x01}
				case withPw:
					want = []uint16{0x1630, 0x0101, 0x0401}
				}
				if got := cmds(t, s); !slices.Equal(got, want) {
					t.Errorf("wire commands %04X, want %04X", got, want)
				}
				if l := leaks(pwFor(tc.fam), lg.text()); len(l) > 0 {
					t.Errorf("password in log: %v", l)
				}
			})
		}
	}
}

// Unlock after connect, lock before close; binary and ASCII.
func TestL2SessionUnlockLock(t *testing.T) {
	for _, code := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
		t.Run(fmt.Sprint("code", code), func(t *testing.T) {
			s := startSim(t, "iqr", code, func(o *plcsim.Options) { o.Password = pwLong })
			cfg, _, lg := sessCfg(s, IQR, code)
			cfg.Password = func() (string, error) { return pwLong, nil }
			c := New(cfg)
			if err := s.sim.SetWords("D", 0, 0x1234); err != nil {
				t.Fatal(err)
			}
			got, err := c.ReadWords(ref("D", 0), 1)
			wantWords(t, got, err, 0x1234)
			if err := c.Close(true); err != nil {
				t.Fatal(err)
			}
			if got, want := cmds(t, s), []uint16{0x1630, 0x0101, 0x0401, 0x1631}; !slices.Equal(got, want) {
				t.Errorf("wire commands %04X, want %04X", got, want)
			}
			if l := leaks(pwLong, lg.text()); len(l) > 0 {
				t.Errorf("password in log: %v", l)
			}
		})
	}
	t.Run("Close(false) sends no 1631", func(t *testing.T) {
		s := startSim(t, "iqr", slmp.Binary, func(o *plcsim.Options) { o.Password = pwLong })
		cfg, _, _ := sessCfg(s, IQR, slmp.Binary)
		cfg.Password = func() (string, error) { return pwLong, nil }
		c := New(cfg)
		if _, err := c.ReadWords(ref("D", 0), 1); err != nil {
			t.Fatal(err)
		}
		_ = c.Close(false)
		if n := count(cmds(t, s), 0x1631); n != 0 {
			t.Errorf("1631 sent %d times", n)
		}
	})
}

// A wrong password: exactly one 1630, nothing else sent, DOWN, password failure, connection closed.
func TestL2SessionWrongPassword(t *testing.T) {
	const wrong = "WrongPw-9981"
	s := startSim(t, "iqr", slmp.Binary, func(o *plcsim.Options) { o.Password = pwLong })
	cfg, rec, lg := sessCfg(s, IQR, slmp.Binary)
	cfg.Password = func() (string, error) { return wrong, nil }
	cfg.BackoffMin, cfg.BackoffMax = time.Hour, time.Hour // the hold-off outlasts the test
	c := New(cfg)
	defer c.Close(false)
	_, err := c.ReadWords(ref("D", 0), 1)
	if err == nil || Classify(err) != CatPasswordFailure {
		t.Fatalf("err = %v, category %v", err, Classify(err))
	}
	if got := cmds(t, s); !slices.Equal(got, []uint16{0x1630}) {
		t.Errorf("wire commands %04X, want exactly one 1630", got)
	}
	if fmt.Sprint(rec.states()) != "[false]" {
		t.Errorf("states %v", rec.states())
	}
	if c.conn != nil {
		t.Error("connection must be closed")
	}
	// The next command inside the hold-off fails fast and sends no second 1630 (spec/05 §2: lock-out counts).
	if _, err2 := c.ReadWords(ref("D", 0), 1); !errors.Is(err2, ErrBackoff) {
		t.Errorf("second command: %v, want ErrBackoff", err2)
	}
	if got := cmds(t, s); !slices.Equal(got, []uint16{0x1630}) {
		t.Errorf("wire commands after hold-off %04X, want exactly one 1630", got)
	}
	for _, pw := range []string{wrong, pwLong} {
		if l := leaks(pw, err.Error(), lg.text()); len(l) > 0 {
			t.Errorf("password in error or log: %v", l)
		}
	}
}

// The PLC is locked and the client has no password: every command gets C201H, nothing is unlocked or retried.
func TestL2SessionLockedWithoutPassword(t *testing.T) {
	s := startSim(t, "iqr", slmp.Binary, func(o *plcsim.Options) { o.Password = pwLong })
	cfg, rec, _ := sessCfg(s, IQR, slmp.Binary)
	c := New(cfg)
	defer c.Close(false)
	_, err := c.ReadWords(ref("D", 0), 1)
	if Classify(err) != CatLocked {
		t.Fatalf("err = %v, category %v", err, Classify(err))
	}
	if got := cmds(t, s); !slices.Equal(got, []uint16{0x0101, 0x0401}) { // identify answered C201H: warning, kept
		t.Errorf("wire commands %04X", got)
	}
	if len(rec.states()) != 0 {
		t.Errorf("states %v, want none (D-5)", rec.states())
	}
}

// C201H on a command: unlock (1630) and one retry.
func TestL2SessionC201UnlockRetry(t *testing.T) {
	var reads atomic.Int32
	s := startSim(t, "iqr", slmp.Binary, func(o *plcsim.Options) {
		o.Password = pwLong
		o.OnRequest = func(r slmp.Request) plcsim.Fault {
			if r.Command == 0x0401 && reads.Add(1) == 1 {
				return plcsim.Fault{EndCode: slmp.EndLocked}
			}
			return plcsim.Fault{}
		}
	})
	if err := s.sim.SetWords("D", 0, 0x4242); err != nil {
		t.Fatal(err)
	}
	cfg, _, lg := sessCfg(s, IQR, slmp.Binary)
	cfg.Password = func() (string, error) { return pwLong, nil }
	c := New(cfg)
	defer c.Close(false)
	got, err := c.ReadWords(ref("D", 0), 1)
	wantWords(t, got, err, 0x4242)
	if want := []uint16{0x1630, 0x0101, 0x0401, 0x1630, 0x0401}; !slices.Equal(cmds(t, s), want) {
		t.Errorf("wire commands %04X, want %04X", cmds(t, s), want)
	}
	if l := leaks(pwLong, lg.text()); len(l) > 0 {
		t.Errorf("password in log: %v", l)
	}
}

// D-5: an end code on identify is a warning; the connection is kept and the state is unchanged. A timeout on
// identify fails the command as a transport error.
func TestL2SessionIdentifyEndCode(t *testing.T) {
	t.Run("3E", func(t *testing.T) {
		s := startSim(t, "q", slmp.Binary, func(o *plcsim.Options) {
			o.OnRequest = func(r slmp.Request) plcsim.Fault {
				if r.Command == 0x0101 {
					return plcsim.Fault{EndCode: 0xC059}
				}
				return plcsim.Fault{}
			}
		})
		cfg, rec, lg := sessCfg(s, Q, slmp.Binary)
		c := New(cfg)
		defer c.Close(false)
		for range 2 {
			if _, err := c.ReadWords(ref("D", 0), 1); err != nil {
				t.Fatal(err)
			}
		}
		if len(rec.states()) != 0 || s.dials.Load() != 1 || len(lg.grep("WARN melsec "+cfg.Addr+": identify refused")) != 1 {
			t.Errorf("states %v dials %d log %s", rec.states(), s.dials.Load(), lg.text())
		}
	})
	t.Run("1E", func(t *testing.T) {
		s := startSim(t, "fx3", slmp.Binary, func(o *plcsim.Options) {
			o.OnRequest1E = func(r mc1e.Request) plcsim.Fault {
				if r.Cmd == mc1e.ReadModel {
					return plcsim.Fault{EndCode: 0x50}
				}
				return plcsim.Fault{}
			}
		})
		cfg, rec, lg := sessCfg(s, FX3, slmp.Binary)
		c := New(cfg)
		defer c.Close(false)
		if _, err := c.ReadWords(ref("D", 0), 1); err != nil {
			t.Fatal(err)
		}
		if len(rec.states()) != 0 || s.dials.Load() != 1 || len(lg.grep("identify refused")) != 1 {
			t.Errorf("states %v dials %d log %s", rec.states(), s.dials.Load(), lg.text())
		}
	})
	t.Run("timeout", func(t *testing.T) {
		s := startSim(t, "q", slmp.Binary, func(o *plcsim.Options) {
			o.OnRequest = func(r slmp.Request) plcsim.Fault { return plcsim.Fault{Drop: r.Command == 0x0101} }
		})
		cfg, rec, _ := sessCfg(s, Q, slmp.Binary)
		cfg.Timeout = 150 * time.Millisecond
		c := New(cfg)
		defer c.Close(false)
		if _, err := c.ReadWords(ref("D", 0), 1); !isOp(err, "timeout") {
			t.Fatalf("err = %v, want timeout", err)
		}
		if st := rec.states(); len(st) != 1 || st[0] {
			t.Errorf("states %v, want [false]: an unanswered identify is DOWN (WI-25)", st)
		}
	})
}

// WI-25: a PLC that stops answering on an open connection goes DOWN on the timeout, and UP again on the next
// answered exchange; an end code is an answer and changes nothing.
func TestL2SessionSilentPLC(t *testing.T) {
	var silent atomic.Bool
	s := startSim(t, "q", slmp.Binary, func(o *plcsim.Options) {
		o.OnRequest = func(r slmp.Request) plcsim.Fault { return plcsim.Fault{Drop: silent.Load()} }
	})
	cfg, rec, _ := sessCfg(s, Q, slmp.Binary)
	cfg.Timeout = 150 * time.Millisecond
	c := New(cfg)
	defer c.Close(false)
	read := func() error { _, err := c.ReadWords(ref("D", 0), 1); return err }
	if err := read(); err != nil {
		t.Fatal(err)
	}
	silent.Store(true)
	if err := read(); !isOp(err, "timeout") {
		t.Fatalf("err = %v, want timeout", err)
	}
	silent.Store(false)
	for range 2 {
		if err := read(); err != nil {
			t.Fatal(err)
		}
	}
	if st := rec.states(); fmt.Sprint(st) != "[true false true]" {
		t.Errorf("states %v, want [true false true]", st)
	}
}

// Health check: Identify at the interval through the normal path; Close stops it and the goroutine ends.
func TestL2SessionHealthCheck(t *testing.T) {
	s := startSim(t, "q", slmp.Binary, nil)
	cfg, rec, _ := sessCfg(s, Q, slmp.Binary)
	cfg.HealthCheck = 20 * time.Millisecond
	base := runtime.NumGoroutine()
	c := New(cfg)
	waitFor := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for count(cmds(t, s), 0x0101) < n && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor(4) // the session's identify and at least three ticks
	if n := count(cmds(t, s), 0x0101); n < 4 {
		t.Fatalf("identify requests = %d, want >= 4", n)
	}
	if err := c.Close(false); err != nil {
		t.Fatal(err)
	}
	n := len(s.sim.Log())
	time.Sleep(100 * time.Millisecond)
	if len(s.sim.Log()) != n {
		t.Error("health check still sending after Close")
	}
	if err := c.Close(true); err != nil { // a second Close must not panic or block
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if g := runtime.NumGoroutine(); g > base {
		t.Errorf("goroutines %d, want <= %d: health check leaked", g, base)
	}
	if got := rec.states(); len(got) == 0 || got[0] != true {
		t.Errorf("states %v", got)
	}
}

// Health check on a dead PLC reports DOWN without any command.
func TestL2SessionHealthCheckDown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	var downs atomic.Int32
	c := New(Config{Addr: addr, Frame: F3E, Family: Q, Route: slmp.OwnStation, Timeout: time.Second,
		BackoffMin: time.Millisecond, BackoffMax: time.Millisecond, HealthCheck: 10 * time.Millisecond,
		OnState: func(up bool, _ error) {
			if !up {
				downs.Add(1)
			}
		}})
	defer c.Close(false)
	deadline := time.Now().Add(5 * time.Second)
	for downs.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if downs.Load() < 2 {
		t.Errorf("downs = %d, want >= 2 without any command", downs.Load())
	}
}
