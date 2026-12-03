// SPDX-License-Identifier: Apache-2.0

package client

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// logCap is a Logger that keeps every line.
type logCap struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCap) add(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}
func (l *logCap) Debugf(f string, a ...any) { l.add("DEBUG "+f, a...) }
func (l *logCap) Infof(f string, a ...any)  { l.add("INFO "+f, a...) }
func (l *logCap) Warnf(f string, a ...any)  { l.add("WARN "+f, a...) }
func (l *logCap) Errorf(f string, a ...any) { l.add("ERROR "+f, a...) }

func (l *logCap) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// grep returns the lines that contain sub.
func (l *logCap) grep(sub string) []string {
	var out []string
	for _, s := range strings.Split(l.text(), "\n") {
		if strings.Contains(s, sub) {
			out = append(out, s)
		}
	}
	return out
}

// fake is a Config.Dial: every dial makes a net.Pipe whose far end runs serve.
type fake struct {
	dials atomic.Int32
	serve func(net.Conn)
	delay time.Duration // spent inside Dial
}

func (f *fake) dial(_, _ string, _ time.Duration) (net.Conn, error) {
	f.dials.Add(1)
	time.Sleep(f.delay)
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		f.serve(srv)
	}()
	return cli, nil
}

// base is a 3E/4E test config on fake dial.
func base(f Frame, code slmp.DataCode, d *fake) Config {
	return Config{Addr: "plc:5000", Frame: f, Family: IQR, Code: code, Route: slmp.OwnStation,
		Timeout: 2 * time.Second, BackoffMin: time.Millisecond, BackoffMax: 8 * time.Millisecond, Dial: d.dial}
}

func slmpFrame(f Frame) slmp.Frame {
	if f == F4E {
		return slmp.Frame4E
	}
	return slmp.Frame3E
}

// readReq reads one 3E/4E request from a stream.
func readReq(c net.Conn, f Frame, code slmp.DataCode) (slmp.Request, error) {
	buf := make([]byte, slmp.PrefixLen(slmpFrame(f), code))
	if _, err := io.ReadFull(c, buf); err != nil {
		return slmp.Request{}, err
	}
	n, err := slmp.MessageLen(buf)
	if err != nil {
		return slmp.Request{}, err
	}
	msg := make([]byte, n)
	copy(msg, buf)
	if _, err := io.ReadFull(c, msg[len(buf):]); err != nil {
		return slmp.Request{}, err
	}
	return slmp.DecodeRequest(msg)
}

// script serves 3E/4E requests: reply returns the byte slices to write for request i (nil = stay silent).
// chunk writes them one byte at a time.
func script(f Frame, code slmp.DataCode, chunk bool, reply func(i int, r slmp.Request) [][]byte) func(net.Conn) {
	return func(c net.Conn) {
		for i := 0; ; {
			r, err := readReq(c, f, code)
			if err != nil {
				return
			}
			if r.Command == 0x0101 { // the session's identify (design §2.6) is answered here, not counted in i
				if _, err := c.Write(slmp.EncodeResponse(r.Header, slmp.AppendTypeName(nil, slmp.TypeName{Name: "R04CPU", Code: 0x0250}, r.Code))); err != nil {
					return
				}
				continue
			}
			i++
			for _, b := range reply(i-1, r) {
				if !chunk {
					if _, err := c.Write(b); err != nil {
						return
					}
					continue
				}
				for j := range b {
					if _, err := c.Write(b[j : j+1]); err != nil {
						return
					}
				}
			}
		}
	}
}

// wordsResp answers a word read with v.
func wordsResp(r slmp.Request, v ...uint16) []byte {
	return slmp.EncodeResponse(r.Header, slmp.AppendWords(nil, v, r.Code))
}

// serve1E answers each 1E request with reply(i, request); the session's 15H is answered here and not counted in i.
func serve1E(reply func(i int, r mc1e.Request) []byte) func(net.Conn) {
	return func(c net.Conn) {
		for i := 0; ; {
			head := make([]byte, 4) // 15H is 4 bytes; every other request has at least 12
			if _, err := io.ReadFull(c, head); err != nil {
				return
			}
			if head[0] == byte(mc1e.ReadModel) {
				if _, err := c.Write(mc1e.EncodeResponse(mc1e.ReadModel, []byte{0xF3, 0})); err != nil {
					return
				}
				continue
			}
			head = append(head, make([]byte, 8)...)
			if _, err := io.ReadFull(c, head[4:]); err != nil {
				return
			}
			n, err := mc1e.RequestLen(head)
			if err != nil {
				return
			}
			msg := make([]byte, n)
			copy(msg, head)
			if _, err := io.ReadFull(c, msg[12:]); err != nil {
				return
			}
			r, err := mc1e.DecodeRequest(msg)
			if err != nil {
				return
			}
			i++
			if b := reply(i-1, r); b != nil {
				if _, err := c.Write(b); err != nil {
					return
				}
			}
		}
	}
}

var d100 = Ref{Sym: "D", No: 100}
