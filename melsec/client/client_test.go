// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// errResp builds an error response with the error information area (spec/02 §4).
func errResp(r slmp.Request, end uint16) []byte {
	return slmp.EncodeErrorResponse(r, end, slmp.Route{Network: 1, Station: 2, ModuleIO: 0x3FF, Multidrop: 0}, nil)
}

// Design §2.5: text of an end error, and the (sent) suffix when the error information area is absent (gap G-8).
func TestClientEndErrorText(t *testing.T) {
	d := &fake{serve: script(F3E, slmp.Binary, false, func(i int, r slmp.Request) [][]byte {
		if i == 0 {
			return [][]byte{errResp(r, 0xC056)}
		}
		b := slmp.EncodeResponse(r.Header, nil) // end code at bytes 9-10 (3E binary), no error area
		b[9], b[10] = 0x56, 0xC0
		return [][]byte{b}
	})}
	c := New(base(F3E, slmp.Binary, d))
	_, err := c.ReadWords(d100, 1)
	var ee *EndError
	if !errors.As(err, &ee) || ee.End != 0xC056 || ee.Cmd != 0x0401 || ee.Sub != 0 || ee.Sent || ee.Route.Network != 1 {
		t.Fatalf("err = %#v", err)
	}
	want := "melsec: end code C056H (" + Classify(ee).String() + ") cmd=0401 sub=0000 station=01/02/03FF/00"
	if !strings.HasPrefix(err.Error(), want) {
		t.Errorf("text %q, want prefix %q", err, want)
	}
	_, err = c.ReadWords(d100, 1)
	if !errors.As(err, &ee) || !ee.Sent || ee.Route != slmp.OwnStation || !strings.HasSuffix(err.Error(), "station=00/FF/03FF/00 (sent)") {
		t.Errorf("sent route: %v", err)
	}
	if d.dials.Load() != 1 {
		t.Errorf("an end code must keep the connection, dials = %d", d.dials.Load())
	}
	if s := (&EndError{Frame: F3E, End: 0xC05B}).Error(); !strings.Contains(s, "C05BH") {
		t.Errorf("text %q", s)
	}
}

func TestClientEndError1E(t *testing.T) {
	d := &fake{serve: serve1E(func(i int, r mc1e.Request) []byte {
		if i == 0 {
			return mc1e.EncodeErrorResponse(byte(r.Cmd), mc1e.EndPLC, mc1e.AbnMode)
		}
		return mc1e.EncodeErrorResponse(byte(r.Cmd), mc1e.EndPoints, 0)
	})}
	c := New(Config{Addr: "plc:5000", Frame: F1E, Family: FX3, Timeout: time.Second, Dial: d.dial})
	_, err := c.ReadWords(d100, 1)
	var ee *EndError
	if !errors.As(err, &ee) || ee.Frame != F1E || ee.End != 0x5B || ee.Abnormal != 0x11 || ee.Cmd != 1 {
		t.Fatalf("err = %#v", err)
	}
	want := "melsec: 1E end code 5BH abnormal 11H (" + Classify(ee).String() + ") cmd=01H"
	if err.Error() != want {
		t.Errorf("text %q, want %q", err, want)
	}
	_, err = c.ReadWords(d100, 1)
	if !errors.As(err, &ee) || ee.End != 0x57 || strings.Contains(err.Error(), "abnormal") {
		t.Errorf("err = %v", err)
	}
	if d.dials.Load() != 1 {
		t.Errorf("dials = %d, want 1", d.dials.Load())
	}
}

func TestClientTransportErrorUnwrap(t *testing.T) {
	err := error(&TransportError{Op: "dial", Err: ErrBackoff})
	if !errors.Is(err, ErrBackoff) || Classify(err) != CatTransport || err.Error() != "melsec: dial: reconnect backoff active" {
		t.Errorf("%v %v", err, Classify(err))
	}
	if Classify(errors.New("x")) != CatUnknown {
		t.Error("unclassified error must be Unknown")
	}
}

// Design §2.5 attempt loop, driven with a fake classifier because the category table is WI-12's.
func TestClientRetryLoop(t *testing.T) {
	old := classify
	defer func() { classify = old }()
	for _, tc := range []struct {
		name    string
		cat     Category
		retries int
		okAt    int // request index that succeeds; -1 never
		want    int32
	}{
		{"transient retried", CatTransient, 1, 1, 2},
		{"transient out of retries", CatTransient, 0, 1, 1},
		{"transient twice", CatTransient, 2, 2, 3},
		{"PLC timeout retried once", CatPLCTimeout, 5, -1, 2},
		{"PLC timeout without retries", CatPLCTimeout, 0, 1, 1},
		{"locked retried once", CatLocked, 0, -1, 2},
		{"request not retried", CatRequest, 5, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			classify = func(error) Category { return tc.cat }
			var n atomic.Int32
			d := &fake{serve: script(F3E, slmp.Binary, false, func(i int, r slmp.Request) [][]byte {
				if r.Command == 0x1630 {
					return [][]byte{slmp.EncodeResponse(r.Header, nil)}
				}
				n.Add(1)
				if i == tc.okAt {
					return [][]byte{wordsResp(r, 9)}
				}
				return [][]byte{errResp(r, 0xC05E)}
			})}
			cfg := base(F3E, slmp.Binary, d)
			cfg.Retries = tc.retries
			if tc.cat == CatLocked { // unlock needs a password; the session's 1630 and the retry's are answered below
				cfg.Password = func() (string, error) { return "abcdef", nil }
			}
			lg := &logCap{}
			cfg.Log = lg
			_, err := New(cfg).ReadWords(d100, 1)
			if (err == nil) != (tc.okAt >= 0 && int(tc.want) > tc.okAt) {
				t.Errorf("err = %v", err)
			}
			if n.Load() != tc.want {
				t.Errorf("requests = %d, want %d", n.Load(), tc.want)
			}
			if tc.cat == CatPLCTimeout && tc.retries > 0 && len(lg.grep("MonitoringTimer")) != 1 {
				t.Errorf("missing MonitoringTimer hint: %s", lg.text())
			}
		})
	}
}

// Identify: 0101 on 3E, 15H on 1E.
func TestClientIdentify(t *testing.T) {
	d := &fake{serve: script(F3E, slmp.Binary, false, func(_ int, r slmp.Request) [][]byte {
		t.Errorf("command %04X: identify is answered by the script helper", r.Command)
		return nil
	})}
	m, err := New(base(F3E, slmp.Binary, d)).Identify()
	if err != nil || m != (Model{Name: "R04CPU", Code: 0x0250}) {
		t.Fatalf("%v %v", m, err)
	}
}
