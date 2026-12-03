// SPDX-License-Identifier: Apache-2.0

// File merge.go: the REQ-13 read planner (design §3.4, gap G-11; spec/03 §4.3, spec/04 §6, §7.4, spec/06 §2.2).

package client

import (
	"slices"
	"sort"
)

// Span is a word-unit read of N words from Ref.
type Span struct {
	Ref Ref
	N   int
}

// Batch is one request covering the Members (indexes into the input reads).
type Batch struct {
	Span    Span
	Members []int
}

// ReadLimit is the largest n for which a word read of n points at r passes Check (point limit and, on 1E, the
// segment rules of spec/04 §7.4); 0 if none. It is the limit argument of Merge.
func ReadLimit(cfg Config, r Ref) int {
	hi := MaxPoints(cfg, OpReadWords, r)
	if hi < 1 || Check(cfg, OpReadWords, r, 1) != nil {
		return 0
	}
	lo := 1 // Check passes for lo; failure is monotone in n (limit or segment end)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if Check(cfg, OpReadWords, r, mid) == nil {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo
}

// Merge groups reads of one device symbol whose ranges are at most maxGap words apart (0 = contiguous or
// overlapping only) into batches. limit(Span{Ref: start}) is the point limit of a request starting at start; a batch
// never exceeds it unless a single read does (then that read is alone). Batches are ordered by their first member.
// The caller passes only word-unit reads whose Ref.No counts words.
func Merge(reads []Span, maxGap int, limit func(Span) int) []Batch {
	order := make([]int, len(reads))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		ra, rb := reads[order[a]].Ref, reads[order[b]].Ref
		if ra.Sym != rb.Sym {
			return ra.Sym < rb.Sym
		}
		return ra.No < rb.No
	})
	var out []Batch
	var cur *Batch
	var end int
	for _, i := range order {
		r := reads[i]
		rEnd := int(r.Ref.No) + max(r.N, 0)
		if cur != nil && cur.Span.Ref.Sym == r.Ref.Sym && int(r.Ref.No) <= end+maxGap &&
			max(end, rEnd)-int(cur.Span.Ref.No) <= limit(Span{Ref: cur.Span.Ref}) {
			end = max(end, rEnd)
			cur.Span.N = end - int(cur.Span.Ref.No)
			cur.Members = append(cur.Members, i)
			continue
		}
		out = append(out, Batch{Span: r, Members: []int{i}})
		cur, end = &out[len(out)-1], rEnd
	}
	for k := range out {
		slices.Sort(out[k].Members)
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Members[0] < out[b].Members[0] })
	return out
}
