// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"
	"testing"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

func end3(c uint16) error { return &EndError{Frame: F3E, End: c, Cmd: 0x0401, Route: slmp.OwnStation} }

// Every code of spec/05 §2 (3E/4E table), including range ends.
func TestCategoryEndCodes(t *testing.T) {
	rng := func(a, b uint16) []uint16 {
		var o []uint16
		for c := a; c <= b; c++ {
			o = append(o, c)
		}
		return o
	}
	cat := func(c ...[]uint16) []uint16 {
		var o []uint16
		for _, x := range c {
			o = append(o, x...)
		}
		return o
	}
	tab := map[Category][]uint16{
		CatRequest: cat([]uint16{0xC050, 0xC05F, 0xC060, 0xC061, 0xC0D8, 0xC0D9, 0x0050, 0x4001, 0x4002, 0x4003, 0x4005},
			rng(0xC051, 0xC054), rng(0xC056, 0xC059), rng(0xC05A, 0xC05D), rng(0xC070, 0xC075), rng(0x4030, 0x4032),
			rng(0x4040, 0x4044), rng(0x40C0, 0x40D1)),
		CatWriteRefused:    {0x0055, 0x4010, 0x4013, 0x4033, 0x4035, 0x4036},
		CatTransient:       {0x4004, 0x4006, 0x4008, 0xC0B2, 0xC04C},
		CatPLCTimeout:      {0xC05E},
		CatRouting:         {0xC0D3, 0xC0D4, 0xC842, 0xC0B3},
		CatLocked:          {0xC201},
		CatPasswordFailure: cat([]uint16{0xC200, 0xC208}, rng(0xC202, 0xC205), rng(0xC810, 0xC816)),
		CatUnknown:         {0x0001, 0x4000, 0x4007, 0xC055, 0xC206, 0xC817, 0xFFFF},
	}
	for want, codes := range tab {
		for _, c := range codes {
			for _, f := range []Frame{F3E, F4E} {
				if got := Classify(&EndError{Frame: f, End: c}); got != want {
					t.Errorf("frame %d end %04XH: %v, want %v", f, c, got, want)
				}
			}
		}
	}
}

func TestCategory1E(t *testing.T) {
	cases := []struct {
		end, ab byte
		want    Category
	}{
		{0x50, 0, CatRequest}, {0x54, 0, CatRequest}, {0x56, 0, CatRequest}, {0x57, 0, CatRequest}, {0x58, 0, CatRequest},
		{0x5B, 0x10, CatRequest}, {0x5B, 0x18, CatRequest}, {0x5B, 0x11, CatTransient}, {0x5B, 0x12, CatUnknown},
		{0x60, 0, CatPLCTimeout}, {0x51, 0, CatUnknown},
	}
	for _, c := range cases {
		if got := Classify(&EndError{Frame: F1E, End: uint16(c.end), Abnormal: c.ab}); got != c.want {
			t.Errorf("1E %02XH/%02XH: %v, want %v", c.end, c.ab, got, c.want)
		}
	}
}

func TestCategoryOther(t *testing.T) {
	if Classify(&TransportError{Op: "read", Err: errors.New("x")}) != CatTransport {
		t.Error("transport")
	}
	if Classify(fmt.Errorf("wrap: %w", end3(0xC05E))) != CatPLCTimeout {
		t.Error("wrapped EndError must classify")
	}
	if Classify(errors.New("x")) != CatUnknown || Classify(nil) != CatUnknown {
		t.Error("unknown")
	}
}

// Error text format of design §2.5.
func TestCategoryText(t *testing.T) {
	cases := []struct {
		err  *EndError
		want string
	}{
		{&EndError{Frame: F3E, End: 0xC056, Cmd: 0x0401, Route: slmp.Route{Network: 0, Station: 0xFF, ModuleIO: 0x3FF}},
			"melsec: end code C056H (request error) cmd=0401 sub=0000 station=00/FF/03FF/00"},
		{&EndError{Frame: F4E, End: 0xC056, Cmd: 0x0401, Route: slmp.OwnStation, Sent: true},
			"melsec: end code C056H (request error) cmd=0401 sub=0000 station=00/FF/03FF/00 (sent)"},
		{&EndError{Frame: F3E, End: 0x4033, Cmd: 0x1401, Route: slmp.OwnStation},
			"melsec: end code 4033H (write refused) cmd=1401 sub=0000 station=00/FF/03FF/00 see guides/plc-setup.md"},
		{&EndError{Frame: F1E, End: 0x5B, Abnormal: 0x11, Cmd: 0x01}, "melsec: 1E end code 5BH abnormal 11H (transient) cmd=01H"},
		{&EndError{Frame: F1E, End: 0x57, Cmd: 0x01}, "melsec: 1E end code 57H (request error) cmd=01H"},
	}
	for _, c := range cases {
		if got := c.err.Error(); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
}
