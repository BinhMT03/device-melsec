// SPDX-License-Identifier: Apache-2.0

package mc1e

import "fmt"

// Model is the FX3 CPU family column of the device table [FX3-ADP §7.5.1 p.71]; the zero value is invalid.
type Model uint8

const (
	FX3S Model = iota + 1
	FX3G       // also FX3GC
	FX3U       // also FX3UC
)

// Segment is an inclusive range of numeric device numbers.
type Segment struct{ First, Last uint32 }

var (
	segM   = []Segment{{0, 7679}, {8000, 8511}} // [FX3-ADP §7.5.1 p.71]
	segC   = []Segment{{0, 199}, {200, 255}}
	segD   = []Segment{{0, 7999}, {8000, 8511}}
	segMS  = []Segment{{0, 1535}, {8000, 8511}}
	segCS  = []Segment{{0, 31}, {200, 255}}
	segDS  = []Segment{{0, 2999}, {8000, 8511}}
	segXYS = []Segment{{0, 15}}
)

// Segments lists the device number ranges of sym on model m; nil if the device is not there. A request must not
// span two segments (D7999/D8000, M7679/M8000, C199/C200) [FX3-ADP §7.5.1 p.71 *1,*2].
func Segments(m Model, sym string) []Segment {
	if m < FX3S || m > FX3U {
		return nil
	}
	pick := func(s, g, u []Segment) []Segment { return [][]Segment{nil, s, g, u}[m] }
	switch sym {
	case "X":
		return pick(segXYS, []Segment{{0, 127}}, []Segment{{0, 255}})
	case "Y":
		return pick([]Segment{{0, 13}}, []Segment{{0, 127}}, []Segment{{0, 255}})
	case "M":
		return pick(segMS, segM, segM)
	case "S":
		return pick([]Segment{{0, 255}}, []Segment{{0, 4095}}, []Segment{{0, 4095}})
	case "TS", "TN":
		return pick([]Segment{{0, 137}}, []Segment{{0, 319}}, []Segment{{0, 511}})
	case "CS", "CN":
		return pick(segCS, segC, segC)
	case "D":
		return pick(segDS, segD, segD)
	case "R":
		return pick(nil, []Segment{{0, 23999}}, []Segment{{0, 32767}})
	}
	return nil
}

// MaxPoints is the per-command point limit [FX3-ADP §7.4 p.68; §7.5.1 p.71]: 256 / 160 for bit units; word units
// 32 / 10 words on bit devices and 64 points on word devices (CN200+: 64 points = 32 counters [§7.5.5 p.80]).
func MaxPoints(cmd Command, d Device, head uint32) int {
	switch {
	case cmd == ReadBits:
		return 256
	case cmd == WriteBits:
		return 160
	case cmd == ReadWords && d.Kind == KindBit:
		return 32
	case cmd == WriteWords && d.Kind == KindBit:
		return 10
	}
	return 64
}

// RuleError is a request that the ADP refuses; End is the manual code for the rule (spec/05 §1.1).
type RuleError struct {
	Rule string
	End  byte
}

func (e *RuleError) Error() string {
	return fmt.Sprintf("mc1e: rule %s (end code %02XH)", e.Rule, e.End)
}

// Check applies the request rules in the order of design §2.4; nil means the request is acceptable on model m.
func Check(m Model, r Request) *RuleError {
	if r.Cmd == ReadModel {
		return nil
	}
	d, head, n := r.Head.Dev, r.Head.No, r.Points
	segs := Segments(m, d.Sym)
	word := r.Cmd == ReadWords || r.Cmd == WriteWords
	cn200 := d.Sym == "CN" && head >= 200
	switch {
	case segs == nil:
		return &RuleError{"device-not-on-model", EndDevice} // [FX3-ADP §10.3.2 p.160]
	case !word && d.Kind == KindWord:
		return &RuleError{"bit-command-on-word-device", EndHead}
	case word && d.Kind == KindBit && head%16 != 0:
		return &RuleError{"word-head-not-multiple-of-16", EndHead} // [FX3-ADP §7.4 p.68 *1]
	case word && cn200 && n%2 != 0:
		return &RuleError{"cn200-odd-points", EndPoints} // [FX3-ADP §7.5.5 p.80]
	}
	var seg *Segment
	for i := range segs {
		if head >= segs[i].First && head <= segs[i].Last {
			seg = &segs[i]
		}
	}
	if seg == nil {
		return &RuleError{"head-outside-range", EndHead}
	}
	if n < 1 || n > MaxPoints(r.Cmd, d, head) {
		return &RuleError{"points-over-limit", EndPoints}
	}
	span, last := uint32(n), seg.Last //nolint:gosec // G115: 1 <= n <= MaxPoints checked above
	switch {
	case word && d.Kind == KindBit:
		span = uint32(n) * 16 //nolint:gosec // G115: n checked above
		if d.Octal {
			last |= 15 // Y000-Y017 reads on FX3S [FX3-ADP §7.5.5 p.78 *1]
		}
	case cn200:
		span = uint32(n) / 2 //nolint:gosec // G115: n checked above
	}
	if uint64(head)+uint64(span)-1 > uint64(last) {
		return &RuleError{"span-leaves-segment", EndPoints}
	}
	if len(r.Data) != WriteLen(r.Cmd, n) {
		return &RuleError{"write-data-length", EndPoints}
	}
	return nil
}
