// SPDX-License-Identifier: Apache-2.0

package client

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func sp(sym string, no uint32, n int) Span { return Span{Ref{sym, no}, n} }

func lim(n int) func(Span) int { return func(Span) int { return n } }

type mb struct {
	start uint32
	n     int
	mem   []int
}

func got(bs []Batch) []mb {
	var out []mb
	for _, b := range bs {
		out = append(out, mb{b.Span.Ref.No, b.Span.N, b.Members})
	}
	return out
}

func TestMergeTable(t *testing.T) {
	tests := []struct {
		name  string
		reads []Span
		gap   int
		limit int
		want  []mb
	}{
		{"gap 0 contiguous merges", []Span{sp("D", 0, 2), sp("D", 2, 3)}, 0, 64, []mb{{0, 5, []int{0, 1}}}},
		{"gap 0 non-contiguous", []Span{sp("D", 0, 2), sp("D", 3, 1)}, 0, 64, []mb{{0, 2, []int{0}}, {3, 1, []int{1}}}},
		{"gap n merges", []Span{sp("D", 0, 2), sp("D", 5, 1)}, 3, 64, []mb{{0, 6, []int{0, 1}}}},
		{"gap n+1 does not", []Span{sp("D", 0, 2), sp("D", 6, 1)}, 3, 64, []mb{{0, 2, []int{0}}, {6, 1, []int{1}}}},
		{"overlap and contained", []Span{sp("D", 0, 4), sp("D", 2, 4), sp("D", 1, 1)}, 0, 64, []mb{{0, 6, []int{0, 1, 2}}}},
		{"unsorted input, indexes kept", []Span{sp("D", 10, 2), sp("D", 8, 2)}, 0, 64, []mb{{8, 4, []int{0, 1}}}},
		{"different symbols", []Span{sp("D", 0, 1), sp("W", 1, 1), sp("D", 1, 1)}, 0, 64,
			[]mb{{0, 2, []int{0, 2}}, {1, 1, []int{1}}}},
		{"exactly max is one batch", []Span{sp("D", 0, 2), sp("D", 2, 2)}, 0, 4, []mb{{0, 4, []int{0, 1}}}},
		{"max+1 splits", []Span{sp("D", 0, 2), sp("D", 2, 2), sp("D", 4, 1)}, 0, 4, []mb{{0, 4, []int{0, 1}}, {4, 1, []int{2}}}},
		{"single read over limit stays alone", []Span{sp("D", 0, 9), sp("D", 9, 1)}, 0, 4, []mb{{0, 9, []int{0}}, {9, 1, []int{1}}}},
		{"empty", nil, 0, 4, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, got(Merge(tc.reads, tc.gap, lim(tc.limit))))
		})
	}
}

func TestMergeDeterministicOrder(t *testing.T) {
	reads := []Span{sp("W", 0, 1), sp("D", 5, 1), sp("W", 1, 1), sp("D", 0, 1)}
	want := []mb{{0, 2, []int{0, 2}}, {5, 1, []int{1}}, {0, 1, []int{3}}}
	for range 5 {
		assert.Equal(t, want, got(Merge(reads, 0, lim(64))))
	}
}

// TestMergeFX3Segment: with ReadLimit as the limit a merged batch never crosses a segment (spec/04 §7.4) and
// every batch passes Check.
func TestMergeFX3Segment(t *testing.T) {
	cfg := Config{Frame: F1E, Family: FX3}
	limit := func(s Span) int { return ReadLimit(cfg, s.Ref) }
	assert.Equal(t, 10, ReadLimit(cfg, Ref{"D", 7990}))
	assert.Equal(t, 64, ReadLimit(cfg, Ref{"D", 0}))
	assert.Equal(t, 0, ReadLimit(cfg, Ref{"D", 9000}))
	for _, tc := range []struct {
		name  string
		reads []Span
		want  []mb
	}{
		{"D7999/D8000", []Span{sp("D", 7998, 2), sp("D", 8000, 2)}, []mb{{7998, 2, []int{0}}, {8000, 2, []int{1}}}},
		{"D inside segment", []Span{sp("D", 7996, 2), sp("D", 7998, 2)}, []mb{{7996, 4, []int{0, 1}}}},
		{"CN199/CN200", []Span{sp("CN", 198, 2), sp("CN", 200, 2)}, []mb{{198, 2, []int{0}}, {200, 2, []int{1}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bs := Merge(tc.reads, 1000, limit)
			assert.Equal(t, tc.want, got(bs))
			for _, b := range bs {
				assert.NoError(t, Check(cfg, OpReadWords, b.Span.Ref, b.Span.N))
			}
		})
	}
}

func TestMergeReadLimitSLMP(t *testing.T) {
	cfg := Config{Frame: F3E, Family: IQR}
	n := ReadLimit(cfg, Ref{"D", 0})
	assert.Equal(t, MaxPoints(cfg, OpReadWords, Ref{"D", 0}), n)
	assert.Positive(t, n)
	assert.Zero(t, ReadLimit(cfg, Ref{"NOPE", 0}))
}
