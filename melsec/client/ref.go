// SPDX-License-Identifier: Apache-2.0

// File ref.go: device lookup and address parsing for both frames (design §2.2, §3.3).

package client

import (
	"fmt"
	"strconv"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// Kind is the access kind of a device.
type Kind uint8

// Kinds.
const (
	Bit Kind = iota
	Word
	DWord
)

// Device is one device symbol of a frame's table. Sym is canonical (SS/SC/SN come back as STS/STC/STN).
type Device struct {
	Sym     string
	Kind    Kind
	Base    int // 8, 10 or 16: the base of the device number in a profile address
	IQROnly bool
}

// LookupDevice finds sym in the 3E/4E table (slmp) or the 1E table (mc1e) [spec/04 §1, §7.1].
// ZR is decimal (D-10, spec/04 §5.1) although the slmp table flags it hexadecimal (OQ-41).
func LookupDevice(f Frame, sym string) (Device, bool) {
	if f == F1E {
		d, ok := mc1e.Lookup(sym)
		base := 10
		if d.Octal {
			base = 8 // X, Y [spec/04 §7.2]
		}
		return Device{Sym: d.Sym, Kind: map[mc1e.Kind]Kind{mc1e.KindBit: Bit, mc1e.KindWord: Word}[d.Kind], Base: base}, ok
	}
	d, ok := slmp.Lookup(sym)
	base := 10
	if d.Hex && d.Sym != "ZR" {
		base = 16
	}
	kind := map[slmp.Kind]Kind{slmp.KindBit: Bit, slmp.KindWord: Word, slmp.KindDWord: DWord, slmp.KindLongTimer: DWord}[d.Kind]
	return Device{Sym: d.Sym, Kind: kind, Base: base, IQROnly: d.IQROnly}, ok
}

// ParseRef reads addr in the device's own base (spec/04 §5.1) into a Ref carrying the numeric device number.
func ParseRef(f Frame, sym, addr string) (Ref, error) {
	d, ok := LookupDevice(f, sym)
	if !ok {
		return Ref{}, fmt.Errorf("unknown device %q", sym)
	}
	n, err := strconv.ParseUint(addr, d.Base, 32)
	if err != nil {
		return Ref{}, fmt.Errorf("address %q is not a valid base-%d number for device %s", addr, d.Base, d.Sym)
	}
	return Ref{Sym: d.Sym, No: uint32(n)}, nil
}
