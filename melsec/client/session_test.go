// SPDX-License-Identifier: Apache-2.0

package client

// L1 tests of the session policy (design §2.6, spec/05 §5-7) on a scripted peer.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// Distinctive test passwords: the acceptance run greps the verbose test output for them.
const (
	pwLong  = "XyzzY-4417" // iQ-R, FX5: 6-32 chars
	pwShort = "Xy44"       // Q, L: 4 chars
)

// stateRec records OnState calls.
type stateRec struct {
	mu   sync.Mutex
	ups  []bool
	errs []error
}

func (r *stateRec) on(up bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ups, r.errs = append(r.ups, up), append(r.errs, err)
}

func (r *stateRec) states() []bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]bool(nil), r.ups...)
}

// leaks reports every form of pw (plain, hex as in the trace, hex of the ASCII-coded hex) found in texts.
func leaks(pw string, texts ...string) []string {
	var hex, ascii []string
	for _, b := range []byte(pw) {
		hex = append(hex, fmt.Sprintf("%02X", b))
		for _, c := range []byte(fmt.Sprintf("%02X", b)) {
			ascii = append(ascii, fmt.Sprintf("%02X", c))
		}
	}
	var out []string
	for _, tx := range texts {
		for _, f := range []string{pw, strings.Join(hex, " "), strings.Join(ascii, " ")} {
			if strings.Contains(tx, f) {
				out = append(out, f)
			}
		}
	}
	return out
}

func okResp(r slmp.Request) [][]byte { return [][]byte{slmp.EncodeResponse(r.Header, nil)} }

// D-8 and spec/05 §7: Q/L 4 chars, iQ-R/FX5 6-32; a mismatch is a password failure and nothing is sent.
func TestSessionPasswordLength(t *testing.T) {
	for _, tc := range []struct {
		fam Family
		n   int
		ok  bool
	}{
		{Q, 3, false}, {Q, 4, true}, {Q, 5, false},
		{L, 3, false}, {L, 4, true}, {L, 5, false},
		{IQR, 0, false}, {IQR, 5, false}, {IQR, 6, true}, {IQR, 32, true}, {IQR, 33, false},
		{FX5, 5, false}, {FX5, 6, true}, {FX5, 32, true}, {FX5, 33, false},
	} {
		t.Run(fmt.Sprintf("fam%d/len%d", tc.fam, tc.n), func(t *testing.T) {
			pw := strings.Repeat("Xy4", 12)[:tc.n]
			var unlocks atomic.Int32
			d := &fake{serve: script(F3E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte {
				if r.Command == 0x1630 {
					unlocks.Add(1)
				}
				return okResp(r)
			})}
			rec, lg := &stateRec{}, &logCap{}
			cfg := base(F3E, slmp.Binary, d)
			cfg.Family, cfg.Log, cfg.OnState = tc.fam, lg, rec.on
			cfg.Password = func() (string, error) { return pw, nil }
			c := New(cfg)
			_, err := c.Identify()
			if tc.ok {
				if err != nil || unlocks.Load() != 1 || fmt.Sprint(rec.states()) != "[true]" {
					t.Fatalf("err %v unlocks %d states %v", err, unlocks.Load(), rec.states())
				}
				return
			}
			if err == nil || unlocks.Load() != 0 || fmt.Sprint(rec.states()) != "[false]" {
				t.Fatalf("err %v unlocks %d states %v", err, unlocks.Load(), rec.states())
			}
			if c.conn != nil {
				t.Error("the connection must be closed after a password failure")
			}
			if tc.n > 0 {
				if l := leaks(pw, err.Error(), lg.text()); len(l) > 0 {
					t.Errorf("password in error or log: %v", l)
				}
			}
		})
	}
}

func TestSessionPasswordFetchError(t *testing.T) {
	var sent atomic.Int32
	d := &fake{serve: script(F3E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte { sent.Add(1); return okResp(r) })}
	rec := &stateRec{}
	cfg := base(F3E, slmp.Binary, d)
	boom := errors.New("secret store down")
	cfg.Password, cfg.OnState = func() (string, error) { return "", boom }, rec.on
	_, err := New(cfg).Identify()
	if !errors.Is(err, boom) || Classify(err) != CatPasswordFailure || sent.Load() != 0 || fmt.Sprint(rec.states()) != "[false]" {
		t.Fatalf("err %v sent %d states %v", err, sent.Load(), rec.states())
	}
}

// C201H: unlock once and retry; a failed unlock is not retried and reports DOWN (design §2.5).
func TestSessionUnlockFailureNotRetried(t *testing.T) {
	var reads, unlocks atomic.Int32
	d := &fake{serve: script(F3E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte {
		switch r.Command {
		case 0x1630:
			if unlocks.Add(1) == 1 {
				return okResp(r) // the session's unlock
			}
			return [][]byte{errResp(r, slmp.EndPassword)}
		default:
			reads.Add(1)
			return [][]byte{errResp(r, slmp.EndLocked)}
		}
	})}
	rec, lg := &stateRec{}, &logCap{}
	cfg := base(F3E, slmp.Binary, d)
	cfg.Log, cfg.OnState = lg, rec.on
	cfg.Password = func() (string, error) { return pwLong, nil }
	_, err := New(cfg).ReadWords(d100, 1)
	var ee *EndError
	if !errors.As(err, &ee) || ee.End != slmp.EndLocked {
		t.Fatalf("err = %v, want the C201H of the command", err)
	}
	if reads.Load() != 1 || unlocks.Load() != 2 || fmt.Sprint(rec.states()) != "[true false]" {
		t.Errorf("reads %d unlocks %d states %v", reads.Load(), unlocks.Load(), rec.states())
	}
	if l := leaks(pwLong, err.Error(), lg.text()); len(l) > 0 {
		t.Errorf("password in error or log: %v", l)
	}
}

// 15H on 1E: model code logged, a code other than F3H is a warning (C-18), the state goes UP either way.
func TestSessionIdentify1E(t *testing.T) {
	for _, tc := range []struct {
		code byte
		warn bool
	}{{0xF3, false}, {0xA0, true}} {
		t.Run(fmt.Sprintf("%02X", tc.code), func(t *testing.T) {
			d := &fake{serve: func(c net.Conn) {
				for {
					if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
						return
					}
					if _, err := c.Write(mc1e.EncodeResponse(mc1e.ReadModel, []byte{tc.code, 0})); err != nil {
						return
					}
				}
			}}
			rec, lg := &stateRec{}, &logCap{}
			c := New(Config{Addr: "plc:5000", Frame: F1E, Family: FX3, Timeout: time.Second, Dial: d.dial, Log: lg, OnState: rec.on})
			m, err := c.Identify()
			if err != nil || m.Code != uint16(tc.code) || fmt.Sprint(rec.states()) != "[true]" {
				t.Fatalf("%+v %v %v", m, err, rec.states())
			}
			if n := len(lg.grep(fmt.Sprintf("INFO melsec plc:5000: model= code=%04X", tc.code))); n != 1 {
				t.Errorf("model log lines = %d: %s", n, lg.text())
			}
			if w := len(lg.grep("is not F3H")); (w == 1) != tc.warn || w > 1 {
				t.Errorf("warnings = %d, want warn=%v", w, tc.warn)
			}
		})
	}
}

// Close(true) without a configured password sends no 1631; with one it sends 1631 before closing.
func TestSessionLockOnClose(t *testing.T) {
	for _, withPw := range []bool{false, true} {
		var cmds []uint16
		var mu sync.Mutex
		d := &fake{serve: script(F3E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte {
			mu.Lock()
			cmds = append(cmds, r.Command)
			mu.Unlock()
			if r.Command == 0x0401 {
				return [][]byte{wordsResp(r, 1)}
			}
			return okResp(r)
		})}
		cfg := base(F3E, slmp.Binary, d)
		if withPw {
			cfg.Password = func() (string, error) { return pwLong, nil }
		}
		c := New(cfg)
		if _, err := c.ReadWords(d100, 1); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(true); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		got := fmt.Sprintf("%04X", cmds)
		mu.Unlock()
		want := "[0401]"
		if withPw {
			want = "[1630 0401 1631]"
		}
		if got != want {
			t.Errorf("withPw=%v commands %s, want %s", withPw, got, want)
		}
	}
}
