// SPDX-License-Identifier: Apache-2.0

package blackbox

// Test-only helpers for the 1E port of the fx3 preset (docs/design/mc1e-codec.md §3, §4.3). The 1E frame has no
// length field, so a test reads a reply by the length it expects (2 bytes, 4 bytes for 5BH, or 2 + data). Expected
// bytes are literals from docs/spec/05 §1.1 and the rule table; the codec is used only to split data and to build
// requests where a literal would not add anything.

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// code1E is the binary device code of each FX3 symbol, bytes 8-9 of the request, low byte first [FX3-ADP §7.5.1 p.71].
// Hard-coded here, not taken from the codec table, so that a table error shows as a failing test.
var code1E = map[string]uint16{
	"X": 0x5820, "Y": 0x5920, "M": 0x4D20, "S": 0x5320, "TS": 0x5453, "TN": 0x544E,
	"CS": 0x4353, "CN": 0x434E, "D": 0x4420, "R": 0x5220,
}

// f1E builds one binary 1E request [FX3-ADP §7.3.3 p.60]: subheader, PC No., timer (LE, 250 ms units), device number
// (4 B LE), device code (2 B LE), points (00H = 256), fixed 00H, then the write data.
func f1E(cmd, pc byte, timer uint16, code uint16, no uint32, pts byte, data ...byte) []byte {
	b := binary.LittleEndian.AppendUint16([]byte{cmd, pc}, timer)
	b = binary.LittleEndian.AppendUint32(b, no)
	b = binary.LittleEndian.AppendUint16(b, code)
	return append(append(b, pts, 0), data...)
}

// readModel is the 15H request, 4 bytes [FX3-ADP §7.6.3 p.90].
func readModel(pc byte, timer uint16) []byte {
	return binary.LittleEndian.AppendUint16([]byte{byte(mc1e.ReadModel), pc}, timer)
}

// zeros returns n zero bytes.
func zeros(n int) []byte { return make([]byte, n) }

// start1E runs the fx3 simulator with its TCP port on 127.0.0.1:0 and returns the simulator and address.
func start1E(t *testing.T, tweak ...func(*plcsim.Options)) (*plcsim.Sim, string) {
	t.Helper()
	o := plcsim.Options{Profile: preset(t, "fx3"), Code: slmp.Binary}
	for _, f := range tweak {
		f(&o)
	}
	sim := plcsim.New(o)
	t.Cleanup(func() { sim.Close() })
	a, err := sim.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return sim, a.String()
}

// conn1E is a test client on one TCP connection to the 1E port.
type conn1E struct {
	t testing.TB
	c net.Conn
}

func dial1E(t testing.TB, addr string) *conn1E {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &conn1E{t: t, c: c}
}

// send writes b; a write error is fatal.
func (c *conn1E) send(b []byte) {
	c.t.Helper()
	if _, err := c.c.Write(b); err != nil {
		c.t.Fatal(err)
	}
}

// read returns exactly n bytes, or the error (timeout, closed connection).
func (c *conn1E) read(n int) ([]byte, error) {
	if err := c.c.SetReadDeadline(time.Now().Add(ioTimeout)); err != nil {
		return nil, err
	}
	b := make([]byte, n)
	_, err := io.ReadFull(c.c, b)
	return b, err
}

// expect sends req and fails unless the reply is exactly want (its length is the expected reply length).
func (c *conn1E) expect(req []byte, want []byte) {
	c.t.Helper()
	c.send(req)
	got, err := c.read(len(want))
	if err != nil {
		c.t.Fatalf("reply of %d bytes (% X): %v", len(want), want, err)
	}
	if string(got) != string(want) {
		c.t.Fatalf("reply % X, want % X", got, want)
	}
}

// isClosed1E reports that the peer closed the connection (EOF, reset or write to a closed socket).
func isClosed1E(err error) bool {
	return closed(err) || errors.Is(err, syscall.EPIPE)
}

// h1E runs the transport-free core: one request in, the reply out, failing if there is none.
func h1E(t testing.TB, sim *plcsim.Sim, in []byte) []byte {
	t.Helper()
	out, send := sim.Handle(1, in)
	if !send {
		t.Fatalf("no reply to % X", in)
	}
	return out
}
