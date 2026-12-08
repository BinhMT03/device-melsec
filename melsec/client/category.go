// SPDX-License-Identifier: Apache-2.0

// Classify and the category table of design §2.5, transcribed from spec/05 §2 (codes: IQR-ETH §3.5 p.452-462,
// IQR-CPU §34.4 p.541-546, QNU-Y §5.1.4 p.63-64, FX5 §47.1 p.837-841; 1E: spec/05 §2 1E paragraph).

package client

import "errors"

// Category groups end codes by the action they call for.
type Category uint8

// Categories. Prefixed Cat because the design's Category "Transport" clashes with type Transport (deviation, see WI-06 report).
const (
	CatRequest Category = iota
	CatWriteRefused
	CatTransient
	CatPLCTimeout
	CatRouting
	CatLocked
	CatPasswordFailure
	CatTransport
	CatUnknown
)

func (c Category) String() string {
	return [...]string{"request error", "write refused", "transient", "PLC timeout", "routing", "locked",
		"password failure", "transport", "unknown"}[c]
}

// Classify maps an error to its category; anything not in the spec/05 §2 table is CatUnknown (fail-safe, no retry).
func Classify(err error) Category {
	var te *TransportError
	if errors.As(err, &te) {
		return CatTransport
	}
	if errors.Is(err, ErrPassword) {
		return CatPasswordFailure
	}
	var ee *EndError
	if !errors.As(err, &ee) {
		return CatUnknown
	}
	if ee.Frame == F1E {
		return classify1E(ee.End, ee.Abnormal)
	}
	return classifyEnd(ee.End)
}

// classify1E: spec/05 §2, 1E paragraph.
func classify1E(end uint16, abnormal byte) Category {
	switch end {
	case 0x50, 0x54, 0x56, 0x57, 0x58:
		return CatRequest
	case 0x5B:
		switch abnormal {
		case 0x10, 0x18:
			return CatRequest
		case 0x11:
			return CatTransient
		}
	case 0x60:
		return CatPLCTimeout
	}
	return CatUnknown
}

// classifyEnd: spec/05 §2 table for 3E/4E. 4004H is listed under both request error (4001H-4005H) and transient
// (CPU starting); transient wins since the CPU recovers by itself. Ranges are written out only where the spec says "-".
func classifyEnd(c uint16) Category {
	switch {
	case c == 0x0055 || c == 0x4010 || c == 0x4013 || c == 0x4033 || c == 0x4035 || c == 0x4036:
		return CatWriteRefused
	case c == 0x4004 || c == 0x4006 || c == 0x4008 || c == 0xC0B2 || c == 0xC04C:
		return CatTransient
	case c == 0xC05E:
		return CatPLCTimeout
	case c == 0xC0D3 || c == 0xC0D4 || c == 0xC842 || c == 0xC0B3:
		return CatRouting
	case c == 0xC201:
		return CatLocked
	case c == 0xC200 || (c >= 0xC202 && c <= 0xC205) || c == 0xC208 || (c >= 0xC810 && c <= 0xC816):
		return CatPasswordFailure
	case c == 0xC050 || (c >= 0xC051 && c <= 0xC054) || (c >= 0xC056 && c <= 0xC059) || (c >= 0xC05A && c <= 0xC05D) ||
		c == 0xC05F || c == 0xC060 || c == 0xC061 || (c >= 0xC070 && c <= 0xC075) || c == 0xC0D8 || c == 0xC0D9 ||
		c == 0x0050 || (c >= 0x4001 && c <= 0x4005) || (c >= 0x4030 && c <= 0x4032) || (c >= 0x4040 && c <= 0x4044) ||
		(c >= 0x40C0 && c <= 0x40D1):
		return CatRequest
	}
	return CatUnknown
}
