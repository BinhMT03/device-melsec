// SPDX-License-Identifier: Apache-2.0

package slmp

import "testing"

// Expected values are typed from the manual tables, not from limits.go (cites per row).
func TestLimits(t *testing.T) {
	cases := []struct {
		name string
		f    Family
		s    Style
		c    DataCode
		want Limits
	}{
		// SLMP §5.2 p.46, 51, 55, 59; MC §8.2 p.87
		{"Q binary", Q, StyleQL, Binary, Limits{7168, 7168, 960, 960, 192, 188, 1920, 12, 14, 0, 0}},
		{"L ASCII", L, StyleQL, ASCII, Limits{3584, 3584, 960, 960, 192, 188, 1920, 12, 14, 0, 0}},
		{"iQ-R binary 0002/0003", IQR, StyleIQR, Binary, Limits{7168, 7168, 960, 960, 96, 94, 960, 12, 14, 480, 240}},
		{"iQ-R ASCII 0002/0003", IQR, StyleIQR, ASCII, Limits{3584, 3584, 960, 960, 96, 94, 960, 12, 14, 480, 240}},
		{"iQ-R 0000/0001 compat", IQR, StyleQL, Binary, Limits{7168, 7168, 960, 960, 192, 188, 1920, 12, 14, 0, 0}},
		// FX5 §38.1 p.616-617 (CPU) and p.620-621 (intelligent module), lower of both
		{"FX5 ASCII", IQF, StyleQL, ASCII, Limits{1792, 1792, 480, 480, 96, 94, 960, 12, 14, 0, 0}},
		{"FX5 binary", IQF, StyleQL, Binary, Limits{3584, 3584, 960, 949, 123, 188, 1962, 18, 20, 0, 0}},
	}
	for _, c := range cases {
		if got := LimitsFor(c.f, c.s, c.c); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	if LimitsFor(IQF, StyleIQR, Binary) != LimitsFor(IQF, StyleQL, Binary) {
		t.Error("FX5 limits depend on style")
	}
}

func TestEndCodes(t *testing.T) {
	if EndLocked != 0xC201 || EndWordPoints != 0xC051 || EndTimeout != 0xC05E || EndSuccess != 0 {
		t.Error("end code constants")
	}
}
