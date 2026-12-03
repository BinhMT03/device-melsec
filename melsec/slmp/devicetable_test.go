// SPDX-License-Identifier: Apache-2.0

package slmp

import "testing"

// TestDeviceTableSLMP52 pins every device-code row of the manual's table, transcribed from the PDF and NOT from
// device.go [SLMP §5.2 p.36-38]. Columns: symbol, binary code 0002/0003 (p.36-37 "Binary code"), 1-byte code
// 0000/0001 (the "( )" value, 0 = none), ASCII 4-char (0002/0003), ASCII 2-char (0000/0001, "" = "( )" is blank),
// hexadecimal number base, "subcommand 0003 or 0002 only" remark, bit type.
// The manual has 39 distinct rows; the two "Extended data register (D)*4" / "Extended link register (W)*4" rows
// reuse the D (A8H) and W (B4H) codes and add no new code.
// Manual quirks (deliberately not smoothed over):
//   - Step relay row prints ASCII "S**" / "(S***)" and binary "98H" / "(0098H)", i.e. swapped vs every other row (OQ-12);
//     pinned as S*** / S* and 0x0098 / 0x98 like the other rows.
//   - LZ: "Device No. range" base column is blank in the table (decimal assumed, not manual-stated).
//   - ZR: the table says Hexadecimal (serial number access method), R says Decimal; the driver parses ZR decimal
//     (driver.md G-10, OQ-41).
var slmp52 = []struct {
	sym      string
	bin      uint16
	bin1     uint8
	a4, a2   string
	hex, iqr bool
	bit      bool
}{
	{"SM", 0x0091, 0x91, "SM**", "SM", false, false, true},
	{"SD", 0x00A9, 0xA9, "SD**", "SD", false, false, false},
	{"X", 0x009C, 0x9C, "X***", "X*", true, false, true},
	{"Y", 0x009D, 0x9D, "Y***", "Y*", true, false, true},
	{"M", 0x0090, 0x90, "M***", "M*", false, false, true},
	{"L", 0x0092, 0x92, "L***", "L*", false, false, true},
	{"F", 0x0093, 0x93, "F***", "F*", false, false, true},
	{"V", 0x0094, 0x94, "V***", "V*", false, false, true},
	{"B", 0x00A0, 0xA0, "B***", "B*", true, false, true},
	{"D", 0x00A8, 0xA8, "D***", "D*", false, false, false},
	{"W", 0x00B4, 0xB4, "W***", "W*", true, false, false},
	{"TS", 0x00C1, 0xC1, "TS**", "TS", false, false, true},
	{"TC", 0x00C0, 0xC0, "TC**", "TC", false, false, true},
	{"TN", 0x00C2, 0xC2, "TN**", "TN", false, false, false},
	{"LTS", 0x0051, 0, "LTS*", "", false, true, true},
	{"LTC", 0x0050, 0, "LTC*", "", false, true, true},
	{"LTN", 0x0052, 0, "LTN*", "", false, true, false},
	{"STS", 0x00C7, 0xC7, "STS*", "SS", false, false, true},
	{"STC", 0x00C6, 0xC6, "STC*", "SC", false, false, true},
	{"STN", 0x00C8, 0xC8, "STN*", "SN", false, false, false},
	{"LSTS", 0x0059, 0, "LSTS", "", false, true, true},
	{"LSTC", 0x0058, 0, "LSTC", "", false, true, true},
	{"LSTN", 0x005A, 0, "LSTN", "", false, true, false},
	{"CS", 0x00C4, 0xC4, "CS**", "CS", false, false, true},
	{"CC", 0x00C3, 0xC3, "CC**", "CC", false, false, true},
	{"CN", 0x00C5, 0xC5, "CN**", "CN", false, false, false},
	{"LCS", 0x0055, 0, "LCS*", "", false, true, true},
	{"LCC", 0x0054, 0, "LCC*", "", false, true, true},
	{"LCN", 0x0056, 0, "LCN*", "", false, true, false},
	{"SB", 0x00A1, 0xA1, "SB**", "SB", true, false, true},
	{"SW", 0x00B5, 0xB5, "SW**", "SW", true, false, false},
	{"S", 0x0098, 0x98, "S***", "S*", false, false, true},
	{"DX", 0x00A2, 0xA2, "DX**", "DX", true, false, true},
	{"DY", 0x00A3, 0xA3, "DY**", "DY", true, false, true},
	{"Z", 0x00CC, 0xCC, "Z***", "Z*", false, false, false},
	{"LZ", 0x0062, 0, "LZ**", "", false, true, false},
	{"R", 0x00AF, 0xAF, "R***", "R*", false, false, false},
	{"ZR", 0x00B0, 0xB0, "ZR**", "ZR", true, false, false},
	{"RD", 0x002C, 0, "RD**", "", false, true, false},
}

func TestDeviceTableSLMP52(t *testing.T) {
	if len(slmp52) != 39 {
		t.Fatalf("test table has %d rows, the manual has 39", len(slmp52))
	}
	if len(Devices) != len(slmp52) {
		t.Errorf("codec has %d rows, manual has %d", len(Devices), len(slmp52))
	}
	for _, w := range slmp52 {
		t.Run(w.sym, func(t *testing.T) {
			d, ok := Lookup(w.sym)
			if !ok {
				t.Fatal("not in codec table")
			}
			if d.Bin != w.bin || d.ASCII4 != w.a4 || d.ASCII2 != w.a2 || d.Hex != w.hex || d.IQROnly != w.iqr || (d.Kind == KindBit) != w.bit {
				t.Errorf("codec row %+v, manual bin=%04X a4=%q a2=%q hex=%v iqrOnly=%v bit=%v", d, w.bin, w.a4, w.a2, w.hex, w.iqr, w.bit)
			}
			if w.iqr != (w.bin1 == 0) || w.iqr != (w.a2 == "") {
				t.Errorf("test table inconsistent: 0000/0001 form must be blank exactly for 0002/0003-only rows")
			}
			if !w.iqr && uint8(d.Bin) != w.bin1 { //nolint:gosec // G115: low byte by design
				t.Errorf("1-byte code %02X, manual %02X", uint8(d.Bin), w.bin1) //nolint:gosec // G115
			}
		})
	}
	for _, a := range [][2]string{{"SS", "STS"}, {"SC", "STC"}, {"SN", "STN"}} {
		if d, ok := Lookup(a[0]); !ok || d.Sym != a[1] {
			t.Errorf("alias %s -> %+v ok=%v, want %s", a[0], d, ok, a[1])
		}
	}
}
