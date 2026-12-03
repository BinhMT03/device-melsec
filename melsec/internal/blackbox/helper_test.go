// SPDX-License-Identifier: Apache-2.0

package blackbox

// Test-only helpers: a small SLMP client over real sockets, request builders on top of the codec, and the
// variant matrix. Expected end codes are written as literals taken from docs/design/plc-simulator.md §3.3.

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

const ioTimeout = 5 * time.Second

var presets = []string{"iqr", "q", "l", "fx5"}

// variant is one simulated port: preset, data code and frame.
type variant struct {
	preset string
	code   slmp.DataCode
	frame  slmp.Frame
}

func (v variant) String() string {
	c, f := "binary", "3E"
	if v.code == slmp.ASCII {
		c = "ascii"
	}
	if v.frame == slmp.Frame4E {
		f = "4E"
	}
	return v.preset + "/" + c + "/" + f
}

// hdr is the request header for v; serial matters for 4E only.
func (v variant) hdr(serial uint16) slmp.Header {
	return slmp.Header{Frame: v.frame, Code: v.code, Serial: serial, Route: slmp.OwnStation}
}

// variants lists every preset x data code x frame that the preset serves (design §3.2).
func variants(t testing.TB) []variant {
	t.Helper()
	var out []variant
	for _, p := range presets {
		prof := preset(t, p)
		for _, c := range []slmp.DataCode{slmp.Binary, slmp.ASCII} {
			for _, f := range prof.Frames {
				out = append(out, variant{p, c, f})
			}
		}
	}
	return out
}

func preset(t testing.TB, name string) plcsim.Profile {
	t.Helper()
	p, err := plcsim.Preset(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func serves(p plcsim.Profile, f slmp.Frame) bool {
	for _, g := range p.Frames {
		if g == f {
			return true
		}
	}
	return false
}

// harness is one simulator for a variant, listening on 127.0.0.1:0 for TCP and UDP.
type harness struct {
	v    variant
	prof plcsim.Profile
	sim  *plcsim.Sim
	tcp  string
	udp  string
}

// start builds the simulator for v; tweak may change the options before New.
func start(t *testing.T, v variant, tweak ...func(*plcsim.Options)) *harness {
	t.Helper()
	prof := preset(t, v.preset)
	o := plcsim.Options{Profile: prof, Code: v.code}
	for _, f := range tweak {
		f(&o)
	}
	sim := plcsim.New(o)
	t.Cleanup(func() { sim.Close() })
	ta, err := sim.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ua, err := sim.ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &harness{v: v, prof: prof, sim: sim, tcp: ta.String(), udp: ua.String()}
}

// client is the test-only SLMP client: one TCP connection, or one connected UDP socket.
type client struct {
	t   testing.TB // nil for clients used from goroutines (only do/write are then allowed)
	c   net.Conn
	udp bool
	to  time.Duration
}

// connect opens a client without a testing handle, so goroutines can use it.
func (h *harness) connect(udp bool) (*client, error) {
	network, addr := "tcp", h.tcp
	if udp {
		network, addr = "udp", h.udp
	}
	c, err := net.Dial(network, addr)
	if err != nil {
		return nil, err
	}
	return &client{c: c, udp: udp, to: ioTimeout}, nil
}

// dial opens a client that is closed at the end of the test.
func (h *harness) dial(t *testing.T, udp bool) *client {
	t.Helper()
	c, err := h.connect(udp)
	if err != nil {
		t.Fatal(err)
	}
	c.t = t
	t.Cleanup(func() { c.c.Close() })
	return c
}

func (c *client) write(b []byte) error {
	_, err := c.c.Write(b)
	return err
}

// recv reads one reply. TCP reassembles with PrefixLen/MessageLen; UDP takes one datagram.
func (c *client) recv() ([]byte, error) {
	if err := c.c.SetReadDeadline(time.Now().Add(c.to)); err != nil {
		return nil, err
	}
	if c.udp {
		buf := make([]byte, 65536)
		n, err := c.c.Read(buf)
		return buf[:n], err
	}
	head := make([]byte, 2)
	if _, err := io.ReadFull(c.c, head); err != nil {
		return nil, err
	}
	if head[1] != 0 { // ASCII subheader is four characters
		more := make([]byte, 2)
		if _, err := io.ReadFull(c.c, more); err != nil {
			return nil, err
		}
		head = append(head, more...)
	}
	f, code, _, err := slmp.Sniff(head)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, slmp.PrefixLen(f, code))
	copy(msg, head)
	if _, err := io.ReadFull(c.c, msg[len(head):]); err != nil {
		return nil, err
	}
	n, err := slmp.MessageLen(msg)
	if err != nil {
		return nil, err
	}
	if n < len(msg) {
		return nil, errors.New("length field shorter than the prefix")
	}
	rest := make([]byte, n-len(msg))
	if _, err := io.ReadFull(c.c, rest); err != nil {
		return nil, err
	}
	return append(msg, rest...), nil
}

// do sends one encoded request and decodes the reply.
func (c *client) do(req []byte) (slmp.Response, error) {
	if err := c.write(req); err != nil {
		return slmp.Response{}, err
	}
	b, err := c.recv()
	if err != nil {
		return slmp.Response{}, err
	}
	return slmp.DecodeResponse(b)
}

// call is do with a fatal test error.
func (c *client) call(req []byte) slmp.Response {
	c.t.Helper()
	r, err := c.do(req)
	if err != nil {
		c.t.Fatalf("no decodable reply: %v", err)
	}
	return r
}

// send is write with a fatal test error.
func (c *client) send(req []byte) {
	c.t.Helper()
	if err := c.write(req); err != nil {
		c.t.Fatal(err)
	}
}

// silent reports that no reply arrives within d.
func (c *client) silent(d time.Duration) bool {
	old := c.to
	c.to = d
	defer func() { c.to = old }()
	_, err := c.recv()
	var ne net.Error
	return err != nil && errors.As(err, &ne) && ne.Timeout()
}

// closed reports that the peer closed (or reset) the connection.
func closed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)
}

// encodeReq builds and encodes a request from a body (codec only, no testing handle).
func encodeReq(h slmp.Header, timer uint16, s slmp.Style, b slmp.Body) ([]byte, error) {
	r, err := slmp.NewRequest(h, timer, s, b)
	if err != nil {
		return nil, err
	}
	return slmp.EncodeRequest(r)
}

// req is encodeReq with a fatal test error.
func req(t testing.TB, h slmp.Header, timer uint16, s slmp.Style, b slmp.Body) []byte {
	t.Helper()
	out, err := encodeReq(h, timer, s, b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// rawReq encodes a request whose command, subcommand and data are given directly.
func rawReq(t testing.TB, h slmp.Header, timer, cmd, sub uint16, data []byte) []byte {
	t.Helper()
	out, err := slmp.EncodeRequest(slmp.Request{Header: h, Timer: timer, Command: cmd, Subcommand: sub, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// bodyBytes is the request data of body b in data code c.
func bodyBytes(t testing.TB, b slmp.Body, c slmp.DataCode, s slmp.Style) []byte {
	t.Helper()
	out, err := b.Append(nil, c, s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// devRef looks a device symbol up in the codec's device table.
func devRef(t testing.TB, sym string, no uint32) slmp.DeviceRef {
	t.Helper()
	dc, ok := slmp.Lookup(sym)
	if !ok {
		t.Fatalf("device %s not in the codec table", sym)
	}
	return slmp.DeviceRef{Dev: dc, No: no}
}

// wantEnd fails unless the reply carries end code end.
func wantEnd(t testing.TB, r slmp.Response, end uint16) {
	t.Helper()
	if r.EndCode != end {
		t.Fatalf("end code %04XH, want %04XH", r.EndCode, end)
	}
}

func words(t testing.TB, data []byte, n int, c slmp.DataCode) []uint16 {
	t.Helper()
	w, err := slmp.ParseWords(data, n, c)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func bitsOf(t testing.TB, data []byte, n int, c slmp.DataCode) []bool {
	t.Helper()
	b, err := slmp.ParseBits(data, n, c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pwOf returns a password of n characters ch.
func pwOf(n int, ch byte) string { return strings.Repeat(string(ch), n) }

// fakeClock is an injectable Options.Clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)}
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}
