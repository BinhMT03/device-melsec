// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
)

var cmds1e = map[OpKind]mc1e.Command{OpReadBits: mc1e.ReadBits, OpReadWords: mc1e.ReadWords,
	OpWriteBits: mc1e.WriteBits, OpWriteWords: mc1e.WriteWords}

// mc1eProto serves the 1E binary frame of the FX3U-ENET-ADP (spec/02 §7, REQ-38). The 1E frame has no serial, so
// decode never returns errStale. Model is fixed to FX3U: FX3S/FX3G selection is skipped (design §7).
type mc1eProto struct {
	cfg *Config
	req mc1e.Request // the request in flight: ResponseLen and DecodeResponse need it
}

func (p *mc1eProto) minPrefix() int { return 2 }

func (p *mc1eProto) respLen(_ *op, prefix []byte) (int, error) {
	return mc1e.ResponseLen(p.req, prefix)
}

// build turns o into a codec request; dword, unlock and lock do not exist on 1E (spec/03 §6).
func (p *mc1eProto) build(o *op) (mc1e.Request, error) {
	if o.kind == opIdentify {
		return mc1e.Request{Cmd: mc1e.ReadModel, PC: mc1e.OwnPC, Timer: p.cfg.Timer}, nil // 15H, spec/05 §5
	}
	cmd, ok := cmds1e[o.kind]
	if !ok {
		return mc1e.Request{}, fmt.Errorf("melsec: %s is not available on the 1E frame", o.kind)
	}
	d, ok := mc1e.Lookup(o.ref.Sym)
	if !ok {
		return mc1e.Request{}, fmt.Errorf("melsec: unknown 1E device %q", o.ref.Sym)
	}
	r := mc1e.Request{Cmd: cmd, PC: mc1e.OwnPC, Timer: p.cfg.Timer, Head: mc1e.DeviceRef{Dev: d, No: o.ref.No}, Points: o.n}
	switch cmd {
	case mc1e.WriteBits:
		r.Data = mc1e.AppendBits(nil, o.bits)
	case mc1e.WriteWords:
		r.Data = mc1e.AppendWords(nil, o.words)
	}
	return r, nil
}

func (p *mc1eProto) encode(o *op) ([]byte, error) {
	r, err := p.build(o)
	if err != nil {
		return nil, err
	}
	b, err := mc1e.EncodeRequest(r)
	if err != nil {
		return nil, err
	}
	p.req, o.cmd = r, uint16(r.Cmd)
	return b, nil
}

func (p *mc1eProto) decode(o *op, b []byte) error {
	r, err := mc1e.DecodeResponse(p.req, b)
	if err != nil {
		return err
	}
	if r.End != mc1e.EndOK {
		return &EndError{Frame: F1E, End: uint16(r.End), Abnormal: r.Abnormal, Cmd: o.cmd}
	}
	switch o.kind {
	case OpReadBits:
		o.bits, err = mc1e.ParseBits(r.Data, o.n)
	case OpReadWords:
		o.words, err = mc1e.ParseWords(r.Data, o.n)
	case opIdentify:
		if len(r.Data) < 1 {
			return errors.New("melsec: 15H answer without a model code")
		}
		o.model = Model{Code: uint16(r.Data[0])}
	}
	return err
}

// maxPoints: bit and word commands only; 0 for the dword operations (spec/03 §6).
func (p *mc1eProto) maxPoints(k OpKind, r Ref) int {
	d, ok := mc1e.Lookup(r.Sym)
	cmd, isCmd := cmds1e[k]
	if !ok || !isCmd {
		return 0
	}
	return mc1e.MaxPoints(cmd, d, r.No)
}

// check delegates every request rule to mc1e.Check (spec/04 §7.4) on a request of n zeroed points.
func (p *mc1eProto) check(k OpKind, r Ref, n int) error {
	n = max(0, min(n, 512)) // Check reports points-over-limit; do not allocate for absurd n
	o := &op{kind: k, ref: r, n: n, bits: make([]bool, n), words: make([]uint16, n)}
	req, err := p.build(o)
	if err != nil {
		return err
	}
	if re := mc1e.Check(mc1e.FX3U, req); re != nil {
		return fmt.Errorf("melsec: %s on %s: %w", k, r.Sym, re)
	}
	return nil
}
