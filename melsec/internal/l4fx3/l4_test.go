// SPDX-License-Identifier: Apache-2.0

// Package l4fx3 holds L4 tests against a real FX3U + FX3U-ENET-ADP (WI-24, design/mc1e-codec.md §4.4).
// Every test skips unless MELSEC_L4_FX3_ADDR is set, so `make test` stays offline.
//
//	MELSEC_L4_FX3_ADDR=10.1.1.5:5000 go test -count=1 -v ./melsec/internal/l4fx3/
//	MELSEC_L4_FX3_WRITE=D7000-D7099,M7000-M7099   enables write tests inside that Owner-approved range only
//	MELSEC_L4_FX3_CONN=1                          enables the connection-limit probe (may drop other clients)
package l4fx3

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
)

const timer = 0x0010 // 4 s monitoring timer, design §2

func addr(t *testing.T) string {
	a := os.Getenv("MELSEC_L4_FX3_ADDR")
	if a == "" {
		t.Skip("MELSEC_L4_FX3_ADDR not set: L4 not run")
	}
	return a
}

// dial opens one connection after a 1 s pause: the ADP has few connections and slow reuse (OQ-48).
func dial(t *testing.T) net.Conn {
	a := addr(t)
	time.Sleep(time.Second)
	c, err := net.DialTimeout("tcp", a, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", a, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func ref(t *testing.T, sym, no string) mc1e.DeviceRef {
	r, err := mc1e.ParseAddress(sym, no)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// do sends one request and reads exactly one framed response (header, ResponseLen, rest), logging both in hex.
func do(t *testing.T, c net.Conn, req mc1e.Request) mc1e.Response {
	t.Helper()
	b, err := mc1e.EncodeRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(6 * time.Second)) // a failure shows up as a read timeout
	if _, err := c.Write(b); err != nil {
		t.Fatalf("write: %v", err)
	}
	rsp := make([]byte, 2, 2+512)
	if _, err := io.ReadFull(c, rsp); err != nil {
		t.Fatalf("req % x: read header: %v", b, err)
	}
	n, err := mc1e.ResponseLen(req, rsp)
	if err != nil {
		t.Fatal(err)
	}
	rsp = rsp[:n]
	if _, err := io.ReadFull(c, rsp[2:]); err != nil {
		t.Fatalf("req % x: read body after % x: %v", b, rsp[:2], err)
	}
	t.Logf("req % x\n    rsp % x", b, rsp)
	r, err := mc1e.DecodeResponse(req, rsp)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return r
}

func rd(cmd mc1e.Command, r mc1e.DeviceRef, n int) mc1e.Request {
	return mc1e.Request{Cmd: cmd, PC: mc1e.OwnPC, Timer: timer, Head: r, Points: n}
}

// expect is the end code our reading of the manual predicts (mc1e.Check), 00H if accepted.
func expect(req mc1e.Request) byte {
	if e := mc1e.Check(mc1e.FX3U, req); e != nil {
		return e.End
	}
	return mc1e.EndOK
}

type probe struct {
	name     string
	cmd      mc1e.Command
	sym, no  string
	n        int
	pc       byte
	logOnly  string // OQ id when the manual names no code: log the answer, do not assert
	override byte   // expected code when it is not mc1e.Check's (documented rule outside Check)
}

func runProbes(t *testing.T, ps []probe) {
	c := dial(t)
	for _, p := range ps {
		req := rd(p.cmd, ref(t, p.sym, p.no), p.n)
		if p.pc != 0 {
			req.PC = p.pc
		}
		want := expect(req)
		if p.override != 0 {
			want = p.override
		}
		got := do(t, c, req)
		switch {
		case p.logOnly != "":
			t.Logf("%s: end %02XH abnormal %02XH (%s, not asserted; Check predicts %02XH)", p.name, got.End, got.Abnormal, p.logOnly, want)
		case got.End != want:
			t.Errorf("%s: end %02XH abnormal %02XH, manual reading predicts %02XH", p.name, got.End, got.Abnormal, want)
		default:
			t.Logf("%s: end %02XH as predicted, data % x", p.name, got.End, got.Data)
		}
	}
}

// L4-01: first and last number of every FX3U device group [FX3-ADP §7.5.1 p.71].
func TestL4_01_DeviceRanges(t *testing.T) {
	B, W := mc1e.ReadBits, mc1e.ReadWords
	runProbes(t, []probe{
		{name: "X000", cmd: B, sym: "X", no: "0", n: 1}, {name: "X377", cmd: B, sym: "X", no: "377", n: 1},
		{name: "Y000", cmd: B, sym: "Y", no: "0", n: 1}, {name: "Y377", cmd: B, sym: "Y", no: "377", n: 1},
		{name: "M0", cmd: B, sym: "M", no: "0", n: 1}, {name: "M7679", cmd: B, sym: "M", no: "7679", n: 1},
		{name: "M8000", cmd: B, sym: "M", no: "8000", n: 1}, {name: "M8511", cmd: B, sym: "M", no: "8511", n: 1},
		{name: "S0", cmd: B, sym: "S", no: "0", n: 1}, {name: "S4095", cmd: B, sym: "S", no: "4095", n: 1},
		{name: "TS0", cmd: B, sym: "TS", no: "0", n: 1}, {name: "TS511", cmd: B, sym: "TS", no: "511", n: 1},
		{name: "CS0", cmd: B, sym: "CS", no: "0", n: 1}, {name: "CS255", cmd: B, sym: "CS", no: "255", n: 1},
		{name: "TN0", cmd: W, sym: "TN", no: "0", n: 1}, {name: "TN511", cmd: W, sym: "TN", no: "511", n: 1},
		{name: "CN0", cmd: W, sym: "CN", no: "0", n: 1}, {name: "CN199", cmd: W, sym: "CN", no: "199", n: 1},
		{name: "CN200 (2 points)", cmd: W, sym: "CN", no: "200", n: 2}, {name: "CN255 (2 points)", cmd: W, sym: "CN", no: "255", n: 2},
		{name: "D0", cmd: W, sym: "D", no: "0", n: 1}, {name: "D7999", cmd: W, sym: "D", no: "7999", n: 1},
		{name: "D8000", cmd: W, sym: "D", no: "8000", n: 1}, {name: "D8511", cmd: W, sym: "D", no: "8511", n: 1},
		{name: "R0", cmd: W, sym: "R", no: "0", n: 1}, {name: "R32767", cmd: W, sym: "R", no: "32767", n: 1},
	})
}

// L4-02: per-command limits at the boundary [FX3-ADP §7.4 p.68; §7.5.5 p.80].
func TestL4_02_Limits(t *testing.T) {
	B, W := mc1e.ReadBits, mc1e.ReadWords
	runProbes(t, []probe{
		{name: "00H M0 x256 (points byte 00H)", cmd: B, sym: "M", no: "0", n: 256},
		{name: "01H D0 x64", cmd: W, sym: "D", no: "0", n: 64},
		{name: "01H D0 x65", cmd: W, sym: "D", no: "0", n: 65},
		{name: "01H M0 x32 words", cmd: W, sym: "M", no: "0", n: 32},
		{name: "01H M0 x33 words", cmd: W, sym: "M", no: "0", n: 33},
		{name: "01H CN200 x64 points", cmd: W, sym: "CN", no: "200", n: 64},
		// The bench accepts CN200+ reads up to CN255 (L4 log 2026-11-26); v1 keeps the manual limit (open-questions C-19).
		{name: "01H CN200 x66 points", cmd: W, sym: "CN", no: "200", n: 66, logOnly: "C-19"},
		{name: "01H CN200 x114 points (past CN255)", cmd: W, sym: "CN", no: "200", n: 114},
		{name: "01H CN200 x3 points (odd)", cmd: W, sym: "CN", no: "200", n: 3},
	})
}

// L4-03: rule probes. Codes the manual names are asserted; the rest feed OQ-49.
func TestL4_03_Rules(t *testing.T) {
	B, W := mc1e.ReadBits, mc1e.ReadWords
	runProbes(t, []probe{
		{name: "D7999 x2 spans D8000", cmd: W, sym: "D", no: "7999", n: 2, override: mc1e.EndPoints}, // L4 log 2026-11-26
		{name: "D8512 head out of range", cmd: W, sym: "D", no: "8512", n: 1},
		{name: "M1 word head not multiple of 16", cmd: W, sym: "M", no: "1", n: 1},
		{name: "00H on word device D0", cmd: B, sym: "D", no: "0", n: 1, logOnly: "OQ-49"},
		{name: "PC No. 01H", cmd: W, sym: "D", no: "0", n: 1, pc: 0x01, override: mc1e.EndPLC},
		{name: "CN199 x2 spans CN200", cmd: W, sym: "CN", no: "199", n: 2, logOnly: "OQ-49"},
		{name: "M7679 x2 spans M8000", cmd: B, sym: "M", no: "7679", n: 2, logOnly: "OQ-49"},
		{name: "X400 beyond X377", cmd: B, sym: "X", no: "400", n: 1, logOnly: "OQ-49"},
	})
}

// L4-04: unsupported command 06H; logs the reply and whether the connection still serves a read (OQ-49).
// Also 15H read model, the FX3 connect check (open-questions C-18).
func TestL4_04_UnsupportedAndModel(t *testing.T) {
	c := dial(t)
	m := do(t, c, mc1e.Request{Cmd: mc1e.ReadModel, PC: mc1e.OwnPC, Timer: timer})
	if m.End != mc1e.EndOK || len(m.Data) != 2 {
		t.Fatalf("15H: end %02XH data % x", m.End, m.Data)
	}
	t.Logf("15H model code %02XH (F3H = FX3U/FX3UC [FX3-ADP §7.6.3 p.90])", m.Data[0])

	raw := []byte{0x06, 0xFF, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x44, 0x01, 0x00}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write(raw) // a failure shows up on the read below
	got := make([]byte, 64)
	n, err := c.Read(got)
	t.Logf("06H req % x\n    rsp % x (read err %v)", raw, got[:n], err)
	if n < 2 || got[0] != 0x86 || got[1] != mc1e.EndASCII {
		t.Errorf("06H: want 86 50 (50H, subheader not supported [FX3-ADP §10.3.2 p.160]), got % x", got[:n])
	}
	r := do(t, c, rd(mc1e.ReadWords, ref(t, "D", "0"), 1))
	t.Logf("read after 06H on the same connection: end %02XH (OQ-49 bytes consumed)", r.End)
}

// writeRange parses MELSEC_L4_FX3_WRITE ("D7000-D7099,M7000-M7099"); tests skip without it.
func writeRange(t *testing.T) map[string][2]uint32 {
	addr(t)
	env := os.Getenv("MELSEC_L4_FX3_WRITE")
	if env == "" {
		t.Skip("MELSEC_L4_FX3_WRITE not set: write tests not run")
	}
	out := map[string][2]uint32{}
	for _, part := range strings.Split(env, ",") {
		var sym string
		var lo, hi uint32
		if _, err := fmt.Sscanf(strings.Replace(strings.TrimSpace(part), "-", " ", 1), "%1s%d %1s%d", &sym, &lo, &sym, &hi); err != nil || hi < lo {
			t.Fatalf("MELSEC_L4_FX3_WRITE %q: want e.g. D7000-D7099", part)
		}
		out[sym] = [2]uint32{lo, hi}
	}
	return out
}

// guard refuses any write outside the Owner range before it is sent. Bit-device word writes cover 16 points each.
func guard(t *testing.T, allow map[string][2]uint32, req mc1e.Request) {
	t.Helper()
	span := uint32(req.Points) //nolint:gosec // G115: points 1..256
	if req.Cmd == mc1e.WriteWords && req.Head.Dev.Kind == mc1e.KindBit {
		span *= 16
	}
	r, ok := allow[req.Head.Dev.Sym]
	if !ok || req.Head.No < r[0] || req.Head.No+span-1 > r[1] {
		t.Fatalf("refused: write %s x%d outside MELSEC_L4_FX3_WRITE", req.Head, req.Points)
	}
}

// writeRestore reads the originals with readCmd, writes data, reads back, and restores the originals in Cleanup.
func writeRestore(t *testing.T, c net.Conn, allow map[string][2]uint32, wr, readCmd mc1e.Command, head mc1e.DeviceRef, n int, data []byte) {
	t.Helper()
	w := rd(wr, head, n)
	guard(t, allow, w)
	orig := do(t, c, rd(readCmd, head, n))
	if orig.End != mc1e.EndOK {
		t.Fatalf("read originals of %s: end %02XH", head, orig.End)
	}
	t.Cleanup(func() {
		w := rd(wr, head, n)
		w.Data = orig.Data
		if r := do(t, c, w); r.End != mc1e.EndOK {
			t.Errorf("RESTORE FAILED %s x%d: end %02XH, originals % x", head, n, r.End, orig.Data)
			return
		}
		if back := do(t, c, rd(readCmd, head, n)); !bytes.Equal(back.Data, orig.Data) {
			t.Errorf("RESTORE MISMATCH %s: % x, want % x", head, back.Data, orig.Data)
		}
	})
	w.Data = data
	if r := do(t, c, w); r.End != mc1e.EndOK {
		t.Fatalf("write %s: end %02XH abnormal %02XH", head, r.End, r.Abnormal)
	}
	if back := do(t, c, rd(readCmd, head, n)); !bytes.Equal(back.Data, data) {
		t.Errorf("read-back %s: % x, want % x", head, back.Data, data)
	}
}

// L4-05: write/read-back of 03H word, 02H bit and 03H bit-word in the Owner range (OQ-26: RUN/STOP state per report).
func TestL4_05_WriteReadBack(t *testing.T) {
	allow := writeRange(t)
	c := dial(t)
	writeRestore(t, c, allow, mc1e.WriteWords, mc1e.ReadWords, ref(t, "D", "7000"), 4,
		mc1e.AppendWords(nil, []uint16{0x1234, 0x9876, 0x0109, 0xFFFF})) // D100 values of [FX3-ADP §7.5.6 p.82] + FFFFH
	writeRestore(t, c, allow, mc1e.WriteBits, mc1e.ReadBits, ref(t, "M", "7000"), 12,
		mc1e.AppendBits(nil, []bool{false, true, true, true, false, true, false, false, false, false, false, true})) // [FX3-ADP §7.5.3 p.74] pattern
	// M7024-M7039 (head multiple of 16): must not overlap M7000-M7011 above, or its "originals" would be this test's own data.
	writeRestore(t, c, allow, mc1e.WriteWords, mc1e.ReadWords, ref(t, "M", "7024"), 1,
		mc1e.AppendWords(nil, []uint16{0xA55A}))
}

// L4-06: connection-limit probe (OQ-48); opt-in because a full ADP drops other clients.
func TestL4_06_ConnectionLimit(t *testing.T) {
	a := addr(t)
	if os.Getenv("MELSEC_L4_FX3_CONN") != "1" {
		t.Skip("MELSEC_L4_FX3_CONN != 1: connection-limit probe not run")
	}
	req, _ := mc1e.EncodeRequest(rd(mc1e.ReadWords, ref(t, "D", "0"), 1))
	for i := 1; i <= 5; i++ {
		c, err := net.DialTimeout("tcp", a, 3*time.Second)
		if err != nil {
			t.Logf("connection %d: dial: %v", i, err)
			continue
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write(req) // a failure shows up on the read below
		b := make([]byte, 16)
		n, err := c.Read(b)
		t.Logf("connection %d: rsp %s err %v", i, hex.EncodeToString(b[:n]), err)
	}
}
