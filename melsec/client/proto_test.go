// SPDX-License-Identifier: Apache-2.0

package client

import (
	"strings"
	"testing"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

func ref(sym string, no uint32) Ref { return Ref{Sym: sym, No: no} }

// Check and MaxPoints for 3E/4E come from slmp.LimitsFor (spec/03 §4).
func TestProtoCheckSLMP(t *testing.T) {
	iqr := Config{Frame: F3E, Family: IQR, Style: slmp.StyleIQR}
	ql := Config{Frame: F4E, Family: Q}
	ascii := Config{Frame: F3E, Family: L, Code: slmp.ASCII}
	fx5 := Config{Frame: F3E, Family: FX5}
	for _, tc := range []struct {
		name string
		cfg  Config
		k    OpKind
		r    Ref
		n    int
		want string // "" = ok, else a fragment of the error
	}{
		{"iqr words limit", iqr, OpReadWords, ref("D", 0), 960, ""},
		{"iqr words over", iqr, OpReadWords, ref("D", 0), 961, "outside 1..960"},
		{"zero points", iqr, OpReadWords, ref("D", 0), 0, "outside 1..960"},
		{"bits limit binary", ql, OpReadBits, ref("M", 0), 7168, ""},
		{"bits over binary", ql, OpWriteBits, ref("M", 0), 7169, "outside 1..7168"},
		{"bits limit ascii", ascii, OpReadBits, ref("M", 0), 3584, ""},
		{"bits over ascii", ascii, OpReadBits, ref("M", 0), 3585, "outside 1..3584"},
		{"fx5 write words", fx5, OpWriteWords, ref("D", 0), 949, ""},
		{"fx5 write words over", fx5, OpWriteWords, ref("D", 0), 950, "outside 1..949"},
		{"words on a bit device", iqr, OpReadWords, ref("M", 0), 960, ""},
		{"bit units on a word device", iqr, OpReadBits, ref("D", 0), 1, "not allowed"},
		{"dword on LZ", iqr, OpReadDWord, ref("LZ", 0), 1, ""},
		{"dword write on LTN", iqr, OpWriteDWord, ref("LTN", 0), 1, ""},
		{"dword on D", iqr, OpReadDWord, ref("D", 0), 1, "not allowed"},
		{"words on LCN", iqr, OpReadWords, ref("LCN", 0), 1, "not allowed"},
		{"LZ needs iqr subcommand", ql, OpReadDWord, ref("LZ", 0), 1, "iQ-R subcommand"},
		{"unknown device", iqr, OpReadWords, ref("Q", 0), 1, "unknown device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Check(tc.cfg, tc.k, tc.r, tc.n)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("Check = %v, want %q", err, tc.want)
			}
		})
	}
	if got := MaxPoints(iqr, OpReadWords, ref("D", 0)); got != 960 {
		t.Errorf("MaxPoints = %d", got)
	}
	if got := MaxPoints(iqr, OpReadWords, ref("LTN", 0)); got != 0 {
		t.Errorf("MaxPoints on LTN word units = %d, want 0", got)
	}
}

// Check and MaxPoints for 1E come from mc1e.MaxPoints and mc1e.Check (spec/03 §6, spec/04 §7.4).
func TestProtoCheck1E(t *testing.T) {
	cfg := Config{Frame: F1E, Family: FX3}
	for _, tc := range []struct {
		name string
		k    OpKind
		r    Ref
		n    int
		want string
	}{
		{"bits limit", OpReadBits, ref("M", 0), 256, ""},
		{"bits over", OpReadBits, ref("M", 0), 257, "points-over-limit"},
		{"write bits limit", OpWriteBits, ref("M", 0), 160, ""},
		{"write bits over", OpWriteBits, ref("M", 0), 161, "points-over-limit"},
		{"words on D limit", OpReadWords, ref("D", 0), 64, ""},
		{"words on bit device", OpReadWords, ref("M", 0), 32, ""},
		{"word head not a multiple of 16", OpReadWords, ref("M", 8), 1, "word-head-not-multiple-of-16"},
		{"words on bit device over", OpReadWords, ref("M", 0), 33, "points-over-limit"},
		{"write words on bit device over", OpWriteWords, ref("M", 0), 11, "points-over-limit"},
		{"CN200 odd", OpReadWords, ref("CN", 200), 3, "cn200-odd-points"},
		{"CN200 even", OpReadWords, ref("CN", 200), 4, ""},
		{"segment span", OpReadWords, ref("D", 7999), 2, "span-leaves-segment"},
		{"bit command on word device", OpReadBits, ref("D", 0), 1, "bit-command-on-word-device"},
		{"zero points", OpReadWords, ref("D", 0), 0, "points-over-limit"},
		{"absurd points", OpWriteWords, ref("D", 0), 1 << 30, "points-over-limit"},
		{"dword", OpReadDWord, ref("D", 0), 1, "not available on the 1E frame"},
		{"unknown device", OpReadWords, ref("LZ", 0), 1, "unknown 1E device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Check(cfg, tc.k, tc.r, tc.n)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("Check = %v, want %q", err, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		k    OpKind
		r    Ref
		want int
	}{
		{OpReadBits, ref("M", 0), 256}, {OpWriteBits, ref("M", 0), 160}, {OpReadWords, ref("D", 0), 64},
		{OpReadWords, ref("M", 0), 32}, {OpWriteWords, ref("M", 0), 10}, {OpReadDWord, ref("D", 0), 0},
		{OpReadWords, ref("ZZ", 0), 0},
	} {
		if got := MaxPoints(cfg, tc.k, tc.r); got != tc.want {
			t.Errorf("MaxPoints(%s %v) = %d, want %d", tc.k, tc.r, got, tc.want)
		}
	}
}

// The client refuses an out-of-limit call before any I/O (one call = one request, design §2.2).
func TestProtoCallOverLimitNoIO(t *testing.T) {
	d := &fake{}
	c := New(base(F3E, slmp.Binary, d))
	if _, err := c.ReadWords(d100, 961); err == nil {
		t.Fatal("want a Check error")
	}
	if err := c.WriteBits(ref("D", 0), []bool{true}); err == nil {
		t.Fatal("want a Check error")
	}
	if _, err := c.ReadDWord(d100); err == nil {
		t.Fatal("want a Check error")
	}
	if d.dials.Load() != 0 {
		t.Errorf("dials = %d, want 0", d.dials.Load())
	}
}

// 4E stamps an increasing serial per request (REQ-16); the wire carries it.
func TestProtoSerialIncrements(t *testing.T) {
	var serials []uint16
	d := &fake{serve: script(F4E, slmp.ASCII, false, func(_ int, r slmp.Request) [][]byte {
		serials = append(serials, r.Serial)
		return [][]byte{wordsResp(r, 1)}
	})}
	c := New(base(F4E, slmp.ASCII, d))
	for i := 0; i < 3; i++ {
		if _, err := c.ReadWords(d100, 1); err != nil {
			t.Fatal(err)
		}
	}
	if len(serials) != 3 || serials[0] == serials[1] || serials[2] != serials[0]+2 {
		t.Errorf("serials %v", serials)
	}
}
