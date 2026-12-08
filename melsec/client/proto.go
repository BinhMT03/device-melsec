// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// op is one request in flight; encode and decode read and write its fields (design §2.3).
type op struct {
	kind   OpKind
	ref    Ref
	n      int // wire points: words for word units, bits for bit units
	bits   []bool
	words  []uint16
	dword  uint32
	model  Model
	pw     string // opUnlock / opLock; never logged
	serial uint16 // 4E, stamped by encode
	cmd    uint16 // request command and subcommand, for EndError
	sub    uint16
	mask   int // trace: bytes from this offset are shown as ** (0 = none), REQ-36
}

// proto hides the two codecs behind one interface; locking, deadlines, reconnect and trace are shared.
type proto interface {
	encode(o *op) ([]byte, error)              // slmpProto stamps the 4E serial into o
	minPrefix() int                            // slmp.PrefixLen(frame, code) / 2 for 1E
	respLen(o *op, prefix []byte) (int, error) // slmp.MessageLen / mc1e.ResponseLen (REQ-03, spec/02 §6-7)
	decode(o *op, b []byte) error              // result into o; *EndError; errStale on a 4E serial mismatch
	check(k OpKind, r Ref, n int) error        // slmp.LimitsFor (spec/03 §4) / mc1e.Check (spec/03 §6, spec/04 §7.4)
	maxPoints(k OpKind, r Ref) int
}

func newProto(cfg *Config) proto {
	if cfg.Frame == F1E {
		return &mc1eProto{cfg: cfg}
	}
	fam := map[Family]slmp.Family{IQR: slmp.IQR, Q: slmp.Q, L: slmp.L, FX5: slmp.IQF}[cfg.Family] // FX3 has no 3E/4E
	return &slmpProto{cfg: cfg, fam: fam}
}

// Check validates one request against the codec limits and request rules (spec/03 §4, spec/04 §7.4).
func Check(cfg Config, k OpKind, r Ref, n int) error { return newProto(&cfg).check(k, r, n) }

// MaxPoints is the per-request point limit of k on r; 0 = the operation does not exist for the device.
func MaxPoints(cfg Config, k OpKind, r Ref) int { return newProto(&cfg).maxPoints(k, r) }

// slmpProto serves 3E and 4E, binary and ASCII.
type slmpProto struct {
	cfg    *Config
	fam    slmp.Family
	serial uint16
}

func (p *slmpProto) frame() slmp.Frame {
	if p.cfg.Frame == F4E {
		return slmp.Frame4E
	}
	return slmp.Frame3E
}

func (p *slmpProto) minPrefix() int { return slmp.PrefixLen(p.frame(), p.cfg.Code) }

func (p *slmpProto) respLen(_ *op, prefix []byte) (int, error) { return slmp.MessageLen(prefix) }

func (p *slmpProto) encode(o *op) ([]byte, error) {
	body, err := p.body(o)
	if err != nil {
		return nil, err
	}
	h := slmp.Header{Frame: p.frame(), Code: p.cfg.Code, Route: p.cfg.Route}
	if h.Frame == slmp.Frame4E {
		p.serial++ // spec/05 §4: incremented per request, checked on receipt
		h.Serial, o.serial = p.serial, p.serial
	}
	req, err := slmp.NewRequest(h, p.cfg.Timer, p.cfg.Style, body)
	if err != nil {
		return nil, err
	}
	b, err := slmp.EncodeRequest(req)
	if err != nil {
		return nil, err
	}
	o.cmd, o.sub = req.Command, req.Subcommand
	if o.kind == opUnlock || o.kind == opLock {
		w := 2 // timer, command, subcommand: 2 bytes each, 4 chars in ASCII (spec/02 §2)
		if p.cfg.Code == slmp.ASCII {
			w = 4
		}
		o.mask = slmp.PrefixLen(h.Frame, h.Code) + 3*w // everything after the subcommand (spec/05 §2, REQ-36)
	}
	return b, nil
}

func (p *slmpProto) body(o *op) (slmp.Body, error) {
	switch o.kind {
	case opIdentify:
		return slmp.ReadTypeName{}, nil
	case opUnlock, opLock:
		return slmp.RemotePassword{Lock: o.kind == opLock, Password: o.pw}, nil
	}
	d, ok := slmp.Lookup(o.ref.Sym)
	if !ok {
		return nil, fmt.Errorf("melsec: unknown device %q", o.ref.Sym)
	}
	head := slmp.DeviceRef{Dev: d, No: o.ref.No}
	switch o.kind {
	case OpReadBits, OpReadWords:
		return slmp.BatchRead{Head: head, Points: uint16(o.n), Bits: o.kind == OpReadBits}, nil //nolint:gosec // G115: check() bounds n to the family limit
	case OpWriteBits:
		return slmp.BatchWrite{Head: head, Bits: true, BitVals: o.bits}, nil
	case OpWriteWords:
		return slmp.BatchWrite{Head: head, Words: o.words}, nil
	case OpReadDWord:
		return slmp.RandomRead{DWords: []slmp.DeviceRef{head}}, nil
	case OpWriteDWord:
		return slmp.RandomWriteWords{DWords: []slmp.DWordPoint{{Dev: head, Val: o.dword}}}, nil
	}
	return nil, fmt.Errorf("melsec: %s is not a 3E/4E operation", o.kind)
}

func (p *slmpProto) decode(o *op, b []byte) error {
	r, err := slmp.DecodeResponse(b)
	if err != nil {
		return err
	}
	if r.Frame != p.frame() || r.Code != p.cfg.Code {
		return errors.New("response frame or data code differs from the request")
	}
	if r.Frame == slmp.Frame4E && r.Serial != o.serial {
		return errStale
	}
	if r.EndCode != 0 {
		e := &EndError{Frame: p.cfg.Frame, End: r.EndCode, Cmd: o.cmd, Sub: o.sub, Route: p.cfg.Route, Sent: true}
		if r.Err != nil { // the responding station, spec/02 §4; absent is not an error
			e.Route, e.Sent = r.Err.Route, false
		}
		return e
	}
	c := p.cfg.Code
	switch o.kind {
	case OpReadBits:
		o.bits, err = slmp.ParseBits(r.Data, o.n, c)
	case OpReadWords:
		o.words, err = slmp.ParseWords(r.Data, o.n, c)
	case OpReadDWord:
		var dw []uint32
		if _, dw, err = slmp.ParseRandomRead(r.Data, 0, 1, c); err == nil {
			o.dword = dw[0]
		}
	case opIdentify:
		var tn slmp.TypeName
		if tn, err = slmp.ParseTypeName(r.Data, c); err == nil {
			o.model = Model{Name: tn.Name, Code: tn.Code}
		}
	}
	return err
}

// maxPoints per operation and device kind, from the codec table (spec/03 §4). Long timers and counters are
// reached through the dword operations only (design §2.2), so word units on them are 0.
func (p *slmpProto) maxPoints(k OpKind, r Ref) int {
	d, ok := slmp.Lookup(r.Sym)
	if !ok {
		return 0
	}
	l := slmp.LimitsFor(p.fam, p.cfg.Style, p.cfg.Code)
	isBit, isWord := d.Kind == slmp.KindBit, d.Kind == slmp.KindWord
	long := d.Kind == slmp.KindDWord || d.Kind == slmp.KindLongTimer
	switch {
	case k == OpReadBits && isBit:
		return l.ReadBits
	case k == OpWriteBits && isBit:
		return l.WriteBits
	case k == OpReadWords && (isBit || isWord):
		return l.ReadWords
	case k == OpWriteWords && (isBit || isWord):
		return l.WriteWords
	case (k == OpReadDWord || k == OpWriteDWord) && long:
		return 1
	}
	return 0
}

func (p *slmpProto) check(k OpKind, r Ref, n int) error {
	d, ok := slmp.Lookup(r.Sym)
	if !ok {
		return fmt.Errorf("melsec: unknown device %q", r.Sym)
	}
	if d.IQROnly && p.cfg.Style != slmp.StyleIQR {
		return fmt.Errorf("melsec: device %s needs the iQ-R subcommand", d.Sym) // spec/03 §1
	}
	m := p.maxPoints(k, r)
	if m == 0 {
		return fmt.Errorf("melsec: %s is not allowed on device %s", k, d.Sym)
	}
	if n < 1 || n > m {
		return fmt.Errorf("melsec: %s of %d points on %s is outside 1..%d", k, n, d.Sym, m)
	}
	return nil
}
