// SPDX-License-Identifier: Apache-2.0

package slmp

import "strings"

// Kind is the data kind of a device.
type Kind uint8

const (
	KindBit       Kind = iota
	KindWord           // 1 word per point
	KindDWord          // 2 words per point (LCN, LZ)
	KindLongTimer      // 4 words per point (LTN, LSTN) [SLMP §5.2 p.47]
)

// DeviceCode is one row of the device-code table [SLMP §5.2 p.36-38].
type DeviceCode struct {
	Sym     string // "M", "TN", "STN", "LTN", ...
	Kind    Kind
	Bin     uint16 // binary code; the 1-byte form (0000/0001) is the low byte [SLMP §5.2 p.39]
	ASCII4  string // "M***" (0002/0003)                                      [SLMP §5.2 p.38 note *1]
	ASCII2  string // "M*" (0000/0001); "" = 0002/0003 only                   [SLMP §5.2 p.36-37 Remarks]
	Hex     bool   // device number is hexadecimal                            [SLMP §5.2 p.36-37 "Hexadecimal"]
	IQROnly bool   // "Can be specified with the subcommand 0003 or 0002 only" [SLMP §5.2 p.37]
}

func dev(sym string, k Kind, bin uint16, a4, a2 string, hex, iqr bool) DeviceCode {
	return DeviceCode{sym, k, bin, a4, a2, hex, iqr}
}

// Devices is the full table, one row per symbol. Source for every row: [SLMP §5.2 p.36-37] (device code, ASCII/binary
// code, number base, Q/L-only remarks); ASCII padding '*' or space per note *1 [SLMP §5.2 p.38].
var Devices = []DeviceCode{
	dev("SM", KindBit, 0x91, "SM**", "SM", false, false),  // special relay, decimal            [SLMP §5.2 p.36]
	dev("SD", KindWord, 0xA9, "SD**", "SD", false, false), // special register, decimal         [SLMP §5.2 p.36]
	dev("X", KindBit, 0x9C, "X***", "X*", true, false),    // input, hexadecimal                [SLMP §5.2 p.36]
	dev("Y", KindBit, 0x9D, "Y***", "Y*", true, false),    // output, hexadecimal               [SLMP §5.2 p.36]
	dev("M", KindBit, 0x90, "M***", "M*", false, false),   // internal relay, decimal           [SLMP §5.2 p.36]
	dev("L", KindBit, 0x92, "L***", "L*", false, false),   // latch relay, decimal              [SLMP §5.2 p.36]
	dev("F", KindBit, 0x93, "F***", "F*", false, false),   // annunciator, decimal              [SLMP §5.2 p.36]
	dev("V", KindBit, 0x94, "V***", "V*", false, false),   // edge relay, decimal               [SLMP §5.2 p.36]
	dev("B", KindBit, 0xA0, "B***", "B*", true, false),    // link relay, hexadecimal           [SLMP §5.2 p.36]
	dev("D", KindWord, 0xA8, "D***", "D*", false, false),  // data register, decimal            [SLMP §5.2 p.36]
	dev("W", KindWord, 0xB4, "W***", "W*", true, false),   // link register, hexadecimal        [SLMP §5.2 p.36]
	dev("TS", KindBit, 0xC1, "TS**", "TS", false, false),  // timer contact, decimal            [SLMP §5.2 p.36]
	dev("TC", KindBit, 0xC0, "TC**", "TC", false, false),  // timer coil                        [SLMP §5.2 p.36]
	dev("TN", KindWord, 0xC2, "TN**", "TN", false, false), // timer current value               [SLMP §5.2 p.36]
	dev("LTS", KindBit, 0x51, "LTS*", "", false, true),    // long timer contact, 0002/0003 only [SLMP §5.2 p.37]
	dev("LTC", KindBit, 0x50, "LTC*", "", false, true),    // long timer coil                   [SLMP §5.2 p.37]
	// LTN is a double word device whose 0401 point is 4 words [SLMP §5.2 p.37, 47].
	dev("LTN", KindLongTimer, 0x52, "LTN*", "", false, true),
	dev("STS", KindBit, 0xC7, "STS*", "SS", false, false),     // retentive timer contact; 0000/0001 ASCII "SS" [SLMP §5.2 p.37]
	dev("STC", KindBit, 0xC6, "STC*", "SC", false, false),     // retentive timer coil, "SC"                   [SLMP §5.2 p.37]
	dev("STN", KindWord, 0xC8, "STN*", "SN", false, false),    // retentive timer current value, "SN"          [SLMP §5.2 p.37]
	dev("LSTS", KindBit, 0x59, "LSTS", "", false, true),       // long retentive timer contact, 0002/0003 only [SLMP §5.2 p.37]
	dev("LSTC", KindBit, 0x58, "LSTC", "", false, true),       // long retentive timer coil                    [SLMP §5.2 p.37]
	dev("LSTN", KindLongTimer, 0x5A, "LSTN", "", false, true), // current value, 4 words per point         [SLMP §5.2 p.37, 47]
	dev("CS", KindBit, 0xC4, "CS**", "CS", false, false),      // counter contact, decimal [SLMP §5.2 p.37]
	dev("CC", KindBit, 0xC3, "CC**", "CC", false, false),      // counter coil             [SLMP §5.2 p.37]
	dev("CN", KindWord, 0xC5, "CN**", "CN", false, false),     // counter current value    [SLMP §5.2 p.37]
	dev("LCS", KindBit, 0x55, "LCS*", "", false, true),        // long counter contact, 0002/0003 only [SLMP §5.2 p.37]
	dev("LCC", KindBit, 0x54, "LCC*", "", false, true),        // long counter coil                    [SLMP §5.2 p.37]
	dev("LCN", KindDWord, 0x56, "LCN*", "", false, true),      // long counter current value (double word) [SLMP §5.2 p.37]
	dev("SB", KindBit, 0xA1, "SB**", "SB", true, false),       // link special relay, hexadecimal  [SLMP §5.2 p.37]
	dev("SW", KindWord, 0xB5, "SW**", "SW", true, false),      // link special register, hexadecimal [SLMP §5.2 p.37]
	// Step relay: the table prints "S**" / "(S***)" and "98H" / "(0098H)" swapped relative to the other rows (OQ-12);
	// like every other row we emit S*** (0002/0003) and S* (0000/0001) [SLMP §5.2 p.37].
	dev("S", KindBit, 0x98, "S***", "S*", false, false),
	dev("DX", KindBit, 0xA2, "DX**", "DX", true, false),  // direct access input, hexadecimal  [SLMP §5.2 p.37]
	dev("DY", KindBit, 0xA3, "DY**", "DY", true, false),  // direct access output, hexadecimal [SLMP §5.2 p.37]
	dev("Z", KindWord, 0xCC, "Z***", "Z*", false, false), // index register, decimal           [SLMP §5.2 p.37]
	// LZ: number base blank in the SLMP table; decimal per spec/04 §1 (citing IQR-APP §22.1 p.374, FX5 §38.2 p.626;
	// not re-read for this codec). 0002/0003 only [SLMP §5.2 p.37].
	dev("LZ", KindDWord, 0x62, "LZ**", "", false, true),
	dev("R", KindWord, 0xAF, "R***", "R*", false, false), // file register, block switching, decimal [SLMP §5.2 p.37]
	dev("ZR", KindWord, 0xB0, "ZR**", "ZR", true, false), // file register, serial number, hexadecimal [SLMP §5.2 p.37] (OQ-41)
	dev("RD", KindWord, 0x2C, "RD**", "", false, true),   // refresh data register, 0002/0003 only [SLMP §5.2 p.37]
}

var aliases = map[string]string{"SS": "STS", "SC": "STC", "SN": "STN"} // [SLMP §5.2 p.37 (0000/0001 ASCII codes)]

// Lookup finds a device by symbol; SS/SC/SN are accepted as aliases of STS/STC/STN.
func Lookup(sym string) (DeviceCode, bool) {
	if a, ok := aliases[sym]; ok {
		sym = a
	}
	for _, d := range Devices {
		if d.Sym == sym {
			return d, true
		}
	}
	return DeviceCode{}, false
}

type DeviceRef struct {
	Dev DeviceCode
	No  uint32
}

// Field widths per style: code 1 B / 2 chars (0000/0001) or 2 B / 4 chars (0002/0003) [SLMP §5.2 p.38-39];
// head device number 3 B / 6 digits or 4 B / 8 digits [SLMP §5.2 p.39-40].
func devWidths(s Style) (code, num int) {
	if s == StyleIQR {
		return 2, 4
	}
	return 1, 3
}

func base(d DeviceCode) uint32 {
	if d.Hex {
		return 16
	}
	return 10
}

// AppendDevice writes the device field: binary = number then code; ASCII = code then number [SLMP §5.2 p.46-50].
// The ASCII number is in the device's base, zero padded, upper digit first [SLMP §5.2 p.39].
func AppendDevice(dst []byte, d DeviceRef, c DataCode, s Style) ([]byte, error) {
	if d.Dev.IQROnly && s != StyleIQR {
		return nil, derr(KindDevice, 0, "device "+d.Dev.Sym+" needs subcommand 0002/0003")
	}
	cw, nw := devWidths(s)
	if c == Binary {
		if nw == 3 && d.No > 0xFFFFFF {
			return nil, derr(KindDevice, 0, "device number exceeds 3 bytes")
		}
		dst = put(dst, d.No, nw, Binary)
		return put(dst, uint32(d.Dev.Bin), cw, Binary), nil
	}
	code := d.Dev.ASCII2
	if s == StyleIQR {
		code = d.Dev.ASCII4
	}
	dst = append(dst, code...) // '*' padding per note *1 [SLMP §5.2 p.38]
	v, b := d.No, base(d.Dev)
	n := len(dst)
	dst = append(dst, make([]byte, 2*nw)...)
	for i := len(dst) - 1; i >= n; i-- {
		dst[i] = hexd[v%b]
		v /= b
	}
	if v != 0 {
		return nil, derr(KindDevice, 0, "device number exceeds the field width")
	}
	return dst, nil
}

// ParseDevice decodes a device field and returns the bytes consumed. The ASCII code may be padded with '*' or space
// [SLMP §5.2 p.38 note *1]; spaces may replace leading zeros of the number [SLMP §5.2 p.39 note *1].
func ParseDevice(b []byte, c DataCode, s Style) (DeviceRef, int, error) {
	cw, nw := devWidths(s)
	var code DeviceCode
	var ok bool
	var no uint32
	if c == Binary {
		if len(b) < cw+nw {
			return DeviceRef{}, 0, derr(KindShort, len(b), "truncated device field")
		}
		n, _ := get(b, 0, nw, Binary)
		bc, _ := get(b, nw, cw, Binary)
		code, ok = byBin(uint16(bc), s) //nolint:gosec // G115: cw <= 2 bytes read
		no = n
		if !ok {
			return DeviceRef{}, 0, derr(KindDevice, nw, "unknown device code")
		}
		return DeviceRef{code, no}, cw + nw, nil
	}
	if len(b) < 2*(cw+nw) {
		return DeviceRef{}, 0, derr(KindShort, len(b), "truncated device field")
	}
	if code, ok = byASCII(string(b[:2*cw]), s); !ok {
		return DeviceRef{}, 0, derr(KindDevice, 0, "unknown device code")
	}
	for i, ch := range b[2*cw : 2*(cw+nw)] {
		if ch == ' ' {
			ch = '0'
		}
		d := unhex(ch)
		if d < 0 || uint32(d) >= base(code) { //nolint:gosec // G115: d >= 0 checked first
			return DeviceRef{}, 0, derr(KindHex, 2*cw+i, "bad digit in device number")
		}
		no = no*base(code) + uint32(d) //nolint:gosec // G115: 0 <= d < 16 checked above
	}
	return DeviceRef{code, no}, 2 * (cw + nw), nil
}

func byBin(bc uint16, s Style) (DeviceCode, bool) {
	for _, d := range Devices {
		if d.Bin == bc && (s == StyleIQR || !d.IQROnly) {
			return d, true
		}
	}
	return DeviceCode{}, false
}

func byASCII(code string, s Style) (DeviceCode, bool) {
	code = strings.TrimRight(code, "* ")
	for _, d := range Devices {
		n := d.ASCII2
		if s == StyleIQR {
			n = d.ASCII4
		}
		if n != "" && strings.TrimRight(n, "* ") == code {
			return d, true
		}
	}
	return DeviceCode{}, false
}
