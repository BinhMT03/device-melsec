// SPDX-License-Identifier: Apache-2.0

package plcsim

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
)

func fx3(t *testing.T, mod func(*Options)) *Sim { return newSim(t, "fx3", 0, mod) }

// req1E builds a 1E request frame by hand (bytes as on the L4 log).
func req1E(cmd, pc byte, timer uint16, no uint32, code uint16, pts byte, data ...byte) []byte {
	b := binary.LittleEndian.AppendUint16([]byte{cmd, pc}, timer)
	b = binary.LittleEndian.AppendUint32(b, no)
	b = binary.LittleEndian.AppendUint16(b, code)
	return append(append(b, pts, 0), data...)
}

const (
	cD, cM, cX, cCN = 0x4420, 0x4D20, 0x5820, 0x434E
)

func h1(t *testing.T, s *Sim, in []byte) []byte {
	t.Helper()
	out, _ := s.Handle(1, in)
	return out
}

func TestS30_S31_S32_S36_S37_Rules1E(t *testing.T) {
	s := fx3(t, nil)
	cases := []struct {
		name string
		in   []byte
		want []byte
	}{
		{"S-30 3E subheader", []byte{0x50, 0, 0, 0xff}, []byte{0xD0, 0x50}},
		{"S-30 4E subheader", []byte{0x54, 0, 0x34}, []byte{0xD4, 0x50}},
		{"S-30 ASCII subheader", []byte{0x35, 0x30}, []byte{0xB5, 0x50}},
		{"S-31 PC No.", req1E(1, 1, 10, 0, cD, 1), []byte{0x81, 0x5B, 0x10, 0x00}},
		{"S-32 unknown code", req1E(1, 0xFF, 10, 0, 0x4C20, 1), []byte{0x81, 0x56}},
		{"S-32 not on model", req1E(1, 0xFF, 10, 0, 0x5453-1, 1), []byte{0x81, 0x56}},
		{"S-33 bit cmd on word dev", req1E(0, 0xFF, 10, 0, cD, 1), []byte{0x80, 0x58}},
		{"S-34 head not x16", req1E(1, 0xFF, 10, 8, cM, 1), []byte{0x81, 0x58}},
		{"S-35 CN200 odd", req1E(1, 0xFF, 10, 200, cCN, 3), []byte{0x81, 0x57}},
		{"S-36 head out of range", req1E(1, 0xFF, 10, 99999, cD, 1), []byte{0x81, 0x58}},
		{"S-37 over limit", req1E(1, 0xFF, 10, 0, cD, 65), []byte{0x81, 0x57}},
		{"S-38 D7999 x2", req1E(1, 0xFF, 10, 7999, cD, 2), []byte{0x81, 0x57}},
		{"S-38 C199 x2 words", req1E(1, 0xFF, 10, 199, cCN, 2), []byte{0x81, 0x57}},
		{"S-39 write data short", req1E(3, 0xFF, 10, 0, cD, 2, 1, 2), []byte{0x83, 0x57}},
		{"fixed byte != 0", func() []byte { b := req1E(1, 0xFF, 10, 0, cD, 1); b[11] = 1; return b }(), []byte{0x81, 0x57}},
	}
	for _, c := range cases {
		if got := h1(t, s, c.in); !bytes.Equal(got, c.want) {
			t.Errorf("%s: got % X want % X", c.name, got, c.want)
		}
	}
	if _, send := s.Handle(1, nil); send {
		t.Error("empty request answered")
	}
}

func TestReadWrite1E(t *testing.T) {
	s := fx3(t, nil)
	// words
	if got := h1(t, s, req1E(3, 0xFF, 10, 100, cD, 2, 0x34, 0x12, 0x78, 0x56)); !bytes.Equal(got, []byte{0x83, 0}) {
		t.Fatalf("write D: % X", got)
	}
	if got := h1(t, s, req1E(1, 0xFF, 10, 100, cD, 2)); !bytes.Equal(got, []byte{0x81, 0, 0x34, 0x12, 0x78, 0x56}) {
		t.Fatalf("read D: % X", got)
	}
	// bits, 4 bits per point, odd count padded [FX3-ADP §7.3.4 p.66]
	if got := h1(t, s, req1E(2, 0xFF, 10, 5, cM, 3, 0x10, 0x10)); !bytes.Equal(got, []byte{0x82, 0}) {
		t.Fatalf("write M: % X", got)
	}
	if got := h1(t, s, req1E(0, 0xFF, 10, 5, cM, 3)); !bytes.Equal(got, []byte{0x80, 0, 0x10, 0x10}) {
		t.Fatalf("read M: % X", got)
	}
	// word access to bits: M5 and M7 are bits 5 and 7 of word 0 (head 0)
	if got := h1(t, s, req1E(1, 0xFF, 10, 0, cM, 1)); !bytes.Equal(got, []byte{0x81, 0, 0xA0, 0}) {
		t.Fatalf("read M words: % X", got)
	}
	if got := h1(t, s, req1E(3, 0xFF, 10, 16, cM, 1, 0x01, 0x80)); !bytes.Equal(got, []byte{0x83, 0}) {
		t.Fatalf("write M words: % X", got)
	}
	if b, _ := s.Bits("M", 16, 1); !b[0] {
		t.Fatal("M16 not set")
	}
	// X is octal on the wire as a plain number: X017 = 15
	if err := s.SetBits("X", 15, true); err != nil {
		t.Fatal(err)
	}
	if got := h1(t, s, req1E(0, 0xFF, 10, 15, cX, 1)); !bytes.Equal(got, []byte{0x80, 0, 0x10}) {
		t.Fatalf("read X017: % X", got)
	}
	// CN200+ two words per counter, distinct from CN199
	if got := h1(t, s, req1E(3, 0xFF, 10, 200, cCN, 2, 1, 0, 2, 0)); !bytes.Equal(got, []byte{0x83, 0}) {
		t.Fatalf("write CN200: % X", got)
	}
	if w, _ := s.Words("CN", 200, 2); w[0] != 1 || w[1] != 2 {
		t.Fatalf("CN layout %v", w)
	}
	if got := h1(t, s, req1E(1, 0xFF, 10, 255, cCN, 2)); !bytes.Equal(got, []byte{0x81, 0, 0, 0, 0, 0}) {
		t.Fatalf("read CN255: % X", got)
	}
	// read 256 bits (field 00H)
	if got := h1(t, s, req1E(0, 0xFF, 10, 0, cM, 0)); len(got) != 2+128 {
		t.Fatalf("read 256 bits len %d", len(got))
	}
}

func TestS40_Fault1E(t *testing.T) {
	var f Fault
	s := fx3(t, func(o *Options) { o.OnRequest1E = func(mc1e.Request) Fault { return f } })
	f = Fault{Delay: 2 * time.Second}
	// Timer = 1 x 250 ms: 60H is sent at the timer, before the delay ends
	start := time.Now()
	if got := h1(t, s, req1E(1, 0xFF, 1, 0, cD, 1)); !bytes.Equal(got, []byte{0x81, 0x60}) {
		t.Fatalf("S-40: % X", got)
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > time.Second {
		t.Fatalf("S-40 after %v", d)
	}
	f = Fault{Delay: time.Millisecond} // within the timer, and Timer 0 = wait forever
	if got := h1(t, s, req1E(1, 0xFF, 0, 0, cD, 1)); !bytes.Equal(got, []byte{0x81, 0, 0, 0}) {
		t.Fatalf("delay ok: % X", got)
	}
	f = Fault{EndCode: 0x5B, Abnormal: 0x18}
	if got := h1(t, s, req1E(1, 0xFF, 1, 0, cD, 1)); !bytes.Equal(got, []byte{0x81, 0x5B, 0x18, 0}) {
		t.Fatalf("EndCode: % X", got)
	}
	f = Fault{Raw: []byte{9}}
	if got := h1(t, s, req1E(1, 0xFF, 1, 0, cD, 1)); !bytes.Equal(got, []byte{9}) {
		t.Fatalf("Raw: % X", got)
	}
	f = Fault{Drop: true}
	if _, send := s.Handle(1, req1E(1, 0xFF, 1, 0, cD, 1)); send {
		t.Fatal("Drop sent")
	}
	f = Fault{Close: true}
	if _, act := s.handle(1, req1E(1, 0xFF, 1, 0, cD, 1)); act != actClose {
		t.Fatal("Close")
	}
}

func TestTCP1E(t *testing.T) {
	s := fx3(t, nil)
	if _, err := s.ListenUDP("127.0.0.1:0"); err == nil {
		t.Fatal("UDP accepted for 1E")
	}
	a, err := s.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", a.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rd := func(n int) []byte {
		b := make([]byte, n)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second)) // a failure shows up as a read error
		if _, err := c.Read(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	// write split across segments, then a read pipelined behind it (S-27)
	w := req1E(3, 0xFF, 10, 0, cD, 1, 7, 0)
	if _, err := c.Write(w[:5]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := c.Write(append(w[5:], req1E(1, 0xFF, 10, 0, cD, 1)...)); err != nil {
		t.Fatal(err)
	}
	if got := rd(2); !bytes.Equal(got, []byte{0x83, 0}) {
		t.Fatalf("write: % X", got)
	}
	if got := rd(4); !bytes.Equal(got, []byte{0x81, 0, 7, 0}) {
		t.Fatalf("read: % X", got)
	}
	// 15H read model, 4-byte request, then a pipelined read
	if _, err := c.Write([]byte{0x15, 0xFF, 0x0A, 0x00}); err != nil {
		t.Fatal(err)
	}
	if got := rd(4); !bytes.Equal(got, []byte{0x95, 0, 0xF3, 0}) {
		t.Fatalf("15H: % X", got)
	}
	if got := h1(t, s, []byte{0x15, 0x01, 0x0A, 0}); !bytes.Equal(got, []byte{0x95, 0x5B, 0x10, 0}) {
		t.Fatalf("15H PC: % X", got)
	}
	// S-30: 3E request answered D0 50, buffered bytes dropped, connection stays open
	if _, err := c.Write([]byte{0x50, 0, 0, 0xFF, 3, 0, 0x0C, 0}); err != nil {
		t.Fatal(err)
	}
	if got := rd(2); !bytes.Equal(got, []byte{0xD0, 0x50}) {
		t.Fatalf("S-30: % X", got)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := c.Write(req1E(1, 0xFF, 10, 0, cD, 1)); err != nil {
		t.Fatal(err)
	}
	if got := rd(4); !bytes.Equal(got, []byte{0x81, 0, 7, 0}) {
		t.Fatalf("after S-30: % X", got)
	}
}
