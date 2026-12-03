// SPDX-License-Identifier: Apache-2.0

package mc1e

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

// Kind is the access kind of a device: bit devices X Y M S TS CS, word devices TN CN D R [FX3-ADP §7.5.1 p.71].
type Kind uint8

const (
	KindBit Kind = iota
	KindWord
)

// Device is one row of the FX3 device table [FX3-ADP §7.5.1 p.71]. Octal marks X and Y, whose numbers are written in
// octal and carried as the numeric value on the wire.
type Device struct {
	Sym   string
	Code  uint16
	Kind  Kind
	Octal bool
}

var devices = []Device{
	{"X", 0x5820, KindBit, true},   // [FX3-ADP §7.5.1 p.71]
	{"Y", 0x5920, KindBit, true},   // [FX3-ADP §7.5.1 p.71]
	{"M", 0x4D20, KindBit, false},  // [FX3-ADP §7.5.1 p.71] (the 20H 40H printed on p.53/p.66 is a manual typo)
	{"S", 0x5320, KindBit, false},  // [FX3-ADP §7.5.1 p.71]
	{"TS", 0x5453, KindBit, false}, // [FX3-ADP §7.5.1 p.71]
	{"TN", 0x544E, KindWord, false},
	{"CS", 0x4353, KindBit, false},
	{"CN", 0x434E, KindWord, false},
	{"D", 0x4420, KindWord, false}, // [FX3-ADP §7.5.1 p.70]
	{"R", 0x5220, KindWord, false},
}

// Lookup returns the device with the given symbol; only the 10 FX3 symbols exist.
func Lookup(sym string) (Device, bool) {
	for _, d := range devices {
		if d.Sym == sym {
			return d, true
		}
	}
	return Device{}, false
}

func lookupCode(code uint16) (Device, bool) {
	for _, d := range devices {
		if d.Code == code {
			return d, true
		}
	}
	return Device{}, false
}

// DeviceRef is a device and its numeric wire number (X017 -> 15).
type DeviceRef struct {
	Dev Device
	No  uint32
}

// ParseAddress reads addr in the base of the device: octal digits 0-7 for X/Y, decimal otherwise (spec/04 §7.2).
func ParseAddress(sym, addr string) (DeviceRef, error) {
	d, ok := Lookup(sym)
	if !ok {
		return DeviceRef{}, fmt.Errorf("mc1e: unknown device %q", sym)
	}
	base := 10
	if d.Octal {
		base = 8
	}
	n, err := strconv.ParseUint(addr, base, 32)
	if err != nil {
		return DeviceRef{}, fmt.Errorf("mc1e: bad %s address %q", sym, addr)
	}
	return DeviceRef{d, uint32(n)}, nil
}

// String renders the device in its own base: X017, D8000.
func (r DeviceRef) String() string {
	if r.Dev.Octal {
		return fmt.Sprintf("%s%03o", r.Dev.Sym, r.No)
	}
	return fmt.Sprintf("%s%d", r.Dev.Sym, r.No)
}

// appendDevice writes the device field: number 4 bytes LE, then code 2 bytes LE [FX3-ADP §7.5.1 p.70].
func appendDevice(dst []byte, r DeviceRef) []byte {
	return binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint32(dst, r.No), r.Dev.Code)
}
