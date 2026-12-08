// SPDX-License-Identifier: Apache-2.0

package plcsim

import (
	"io"
	"net"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
)

// 1E port of the fx3 preset: FX3U + FX3U-ENET-ADP, binary, TCP (docs/design/mc1e-codec.md §3). Rules S-30..S-41.

const fx3uModel = 0xF3

const drainWait = 20 * time.Millisecond

// presetFX3 is the FX3U profile. Memory sizes: [FX3-ADP §7.5.1 p.71] FX3U column; CN200-255 take two words each.
func presetFX3() Profile {
	return Profile{Name: "fx3", MC1E: mc1e.FX3U, MaxConns: 4 /* [FX3-ADP §6.11 p.49] */, HonourTimer: true, /* [FX3-ADP §10.3.2 p.160] */
		Devices: map[string]int{"X": 256, "Y": 256, "M": 8512, "S": 4096, "TS": 512, "TN": 512, "CS": 256, "CN": 312, "D": 8512, "R": 32768}}
}

// applyFault1E mirrors applyFault for 1E. S-40: 60H at Timer x 250 ms [FX3-ADP §10.3.2 p.160]; the command is not
// executed (SIM-CHOICE, OQ-49).
func (s *Sim) applyFault1E(req mc1e.Request, f Fault) (resp []byte, act action, done bool) {
	if f.Delay > 0 {
		lim := time.Duration(req.Timer) * 250 * time.Millisecond
		if s.o.Profile.HonourTimer && req.Timer != 0 && f.Delay > lim {
			time.Sleep(lim)
			return mc1e.EncodeErrorResponse(byte(req.Cmd), mc1e.EndTimeout, 0), actSend, true
		}
		time.Sleep(f.Delay)
	}
	switch {
	case f.Drop:
		return nil, actNone, true
	case f.Close:
		return nil, actClose, true
	case f.Raw != nil:
		return f.Raw, actSend, true
	case f.EndCode != 0:
		return mc1e.EncodeErrorResponse(byte(req.Cmd), byte(f.EndCode), f.Abnormal), actSend, true //nolint:gosec // G115: 1E end codes are 1 byte
	}
	return nil, 0, false
}

func (s *Sim) handle1E(conn ConnID, raw []byte) (resp []byte, act action) {
	defer func() {
		if act != actSend {
			resp = nil
		}
		s.record(conn, raw, resp)
	}()
	if len(raw) == 0 {
		return nil, actNone
	}
	if raw[0] > byte(mc1e.WriteWords) && raw[0] != byte(mc1e.ReadModel) {
		// S-30 3E/4E/ASCII subheaders and everything above 03H except 15H: sub|80H, 50H [FX3-ADP §10.3.2 p.160; L4 log D0 50].
		return mc1e.EncodeErrorResponse(raw[0], mc1e.EndASCII, 0), actSend
	}
	if len(raw) >= 2 && raw[1] != mc1e.OwnPC {
		// S-31 [FX3-ADP §10.3.3 p.161; L4 log 81 5B 10 00]; checked before the request is decoded so it wins over S-32
		return mc1e.EncodeErrorResponse(raw[0], mc1e.EndPLC, mc1e.AbnPCNo), actSend
	}
	req, err := mc1e.DecodeRequest(raw)
	if err != nil {
		if de, ok := err.(*mc1e.DecodeError); ok && de.Kind == mc1e.KindDevice {
			return mc1e.EncodeErrorResponse(raw[0], mc1e.EndDevice, 0), actSend // S-32 [FX3-ADP §10.3.2 p.160]
		}
		// S-39 length does not match the points [FX3-ADP §10.3.2 p.160]. SIM-CHOICE (OQ-49): the same 57H for a
		// short frame or a non-zero fixed byte, which the manual does not describe.
		return mc1e.EncodeErrorResponse(raw[0], mc1e.EndPoints, 0), actSend
	}
	if s.o.OnRequest1E != nil {
		if r, a, done := s.applyFault1E(req, s.o.OnRequest1E(req)); done {
			return r, a
		}
	}
	if re := mc1e.Check(s.o.Profile.MC1E, req); re != nil { // S-32..S-39 in Check order (design §2.4)
		return mc1e.EncodeErrorResponse(raw[0], re.End, 0), actSend
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = s.o.Clock()
	if req.Cmd == mc1e.ReadModel { // 15H: F3H = FX3U/FX3UC [FX3-ADP §7.6.3 p.90]; L4 log 95 00 F3 00
		return mc1e.EncodeResponse(req.Cmd, []byte{fx3uModel, 0}), actSend
	}
	m := s.mem[req.Head.Dev.Sym]
	if m == nil { // profile override removed the device; SIM-CHOICE (OQ-49) same as "not on the model"
		return mc1e.EncodeErrorResponse(raw[0], mc1e.EndDevice, 0), actSend
	}
	head, n := int(req.Head.No), req.Points
	if req.Head.Dev.Sym == "CN" && head >= 200 {
		head, n = 200+2*(head-200), req.Points // CN200+ are two words each (sim-internal layout)
	}
	var data []byte
	switch req.Cmd {
	case mc1e.ReadBits:
		if !m.bitSpan(head, n) {
			return mc1e.EncodeErrorResponse(raw[0], mc1e.EndPoints, 0), actSend // SIM-CHOICE (OQ-49): override shrank memory
		}
		data = mc1e.AppendBits(nil, m.readBits(head, n))
	case mc1e.ReadWords:
		if !m.wordSpan(head, n) {
			return mc1e.EncodeErrorResponse(raw[0], mc1e.EndPoints, 0), actSend // SIM-CHOICE (OQ-49)
		}
		data = mc1e.AppendWords(nil, m.readWords(head, n))
	case mc1e.WriteBits:
		v, err := mc1e.ParseBits(req.Data, n)
		if err != nil || !m.bitSpan(head, n) {
			return mc1e.EncodeErrorResponse(raw[0], mc1e.EndPoints, 0), actSend
		}
		m.writeBits(head, v) // write in RUN allowed: SIM-CHOICE (OQ-26)
	case mc1e.WriteWords:
		v, err := mc1e.ParseWords(req.Data, n)
		if err != nil || !m.wordSpan(head, n) {
			return mc1e.EncodeErrorResponse(raw[0], mc1e.EndPoints, 0), actSend
		}
		m.writeWords(head, v) // SIM-CHOICE (OQ-26)
	}
	return mc1e.EncodeResponse(req.Cmd, data), actSend
}

// readMsg1E reads one request: 1 byte, then up to 12, then RequestLen. A subheader above 03H other than 15H is returned alone and
// the bytes already buffered are discarded (S-30, SIM-CHOICE OQ-49).
func readMsg1E(c net.Conn) ([]byte, error) {
	buf := make([]byte, 12)
	if _, err := io.ReadFull(c, buf[:1]); err != nil {
		return nil, err
	}
	if buf[0] == byte(mc1e.ReadModel) { // 4-byte request; RequestLen rejects 15H
		_, err := io.ReadFull(c, buf[1:4])
		return buf[:4], err
	}
	if buf[0] > byte(mc1e.WriteWords) {
		_ = c.SetReadDeadline(time.Now().Add(drainWait))
		_, _ = c.Read(make([]byte, 4096))
		_ = c.SetReadDeadline(time.Time{})
		return buf[:1], nil
	}
	if _, err := io.ReadFull(c, buf[1:]); err != nil {
		return nil, err
	}
	n, err := mc1e.RequestLen(buf)
	if err != nil {
		return buf, nil
	}
	old := len(buf)
	buf = append(buf, make([]byte, n-old)...)
	_, err = io.ReadFull(c, buf[old:])
	return buf, err
}
