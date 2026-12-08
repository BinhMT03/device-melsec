// SPDX-License-Identifier: Apache-2.0

package client

import "testing"

// TestRefParse: address in the device's own base (spec/04 §1, §5.1, §7.2), per frame.
func TestRefParse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		f     Frame
		sym   string
		addr  string
		want  Ref
		wantE bool
	}{
		{"3E D decimal", F3E, "D", "100", Ref{"D", 100}, false},
		{"4E M decimal", F4E, "M", "100", Ref{"M", 100}, false},
		{"3E X hex", F3E, "X", "1F0", Ref{"X", 0x1F0}, false},
		{"3E B hex lower", F3E, "B", "1f", Ref{"B", 0x1F}, false},
		{"3E W hex", F3E, "W", "A0", Ref{"W", 0xA0}, false},
		{"ZR decimal (D-10)", F3E, "ZR", "100", Ref{"ZR", 100}, false},
		{"ZR hex digit rejected", F3E, "ZR", "1F", Ref{}, true},
		{"alias SN", F3E, "SN", "5", Ref{"STN", 5}, false},
		{"decimal rejects hex digit", F3E, "D", "1F", Ref{}, true},
		{"empty", F3E, "D", "", Ref{}, true},
		{"0x prefix", F3E, "X", "0x10", Ref{}, true},
		{"negative", F3E, "D", "-1", Ref{}, true},
		{"overflow", F3E, "D", "4294967296", Ref{}, true},
		{"unknown device", F3E, "Q", "1", Ref{}, true},
		{"1E X octal", F1E, "X", "17", Ref{"X", 15}, false},
		{"1E X377", F1E, "X", "377", Ref{"X", 255}, false},
		{"1E X18 bad digit", F1E, "X", "18", Ref{}, true},
		{"1E Y8 bad digit", F1E, "Y", "8", Ref{}, true},
		{"1E D decimal", F1E, "D", "8000", Ref{"D", 8000}, false},
		{"1E D hex digit rejected", F1E, "D", "1F", Ref{}, true},
		{"1E device not in table", F1E, "TC", "1", Ref{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseRef(tc.f, tc.sym, tc.addr)
			if (err != nil) != tc.wantE || got != tc.want {
				t.Fatalf("ParseRef(%v, %q, %q) = %+v, %v; want %+v, error=%v", tc.f, tc.sym, tc.addr, got, err, tc.want, tc.wantE)
			}
		})
	}
}

// TestRefLookup: base, kind and IQROnly per frame table.
func TestRefLookup(t *testing.T) {
	for _, tc := range []struct {
		f    Frame
		sym  string
		want Device
	}{
		{F3E, "X", Device{"X", Bit, 16, false}},
		{F3E, "D", Device{"D", Word, 10, false}},
		{F4E, "ZR", Device{"ZR", Word, 10, false}},
		{F3E, "LTN", Device{"LTN", DWord, 10, true}},
		{F3E, "LCN", Device{"LCN", DWord, 10, true}},
		{F3E, "SS", Device{"STS", Bit, 10, false}},
		{F1E, "X", Device{"X", Bit, 8, false}},
		{F1E, "CN", Device{"CN", Word, 10, false}},
	} {
		got, ok := LookupDevice(tc.f, tc.sym)
		if !ok || got != tc.want {
			t.Errorf("LookupDevice(%v, %q) = %+v, %v; want %+v", tc.f, tc.sym, got, ok, tc.want)
		}
	}
	if _, ok := LookupDevice(F3E, "NOPE"); ok {
		t.Error("unknown device found")
	}
	if _, ok := LookupDevice(F1E, "ZR"); ok {
		t.Error("ZR found in the 1E table")
	}
}
