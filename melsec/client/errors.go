// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// ErrBackoff is the cause of a TransportError{Op: "dial"} that was refused without dialling (design §2.4).
var ErrBackoff = errors.New("reconnect backoff active")

// errStale marks a 4E response whose serial is not the one awaited; the reader skips it (REQ-16).
var errStale = errors.New("stale serial")

// EndError is a non-zero end code from the PLC (spec/05 §2).
type EndError struct {
	Frame    Frame
	End      uint16     // 3E/4E end code, or the 1E end code byte
	Abnormal byte       // 1E only, after 5BH
	Cmd, Sub uint16     // request command/subcommand (1E: Cmd = command byte)
	Route    slmp.Route // responding route from the error information area, else the sent route
	Sent     bool       // true when Route is the sent route (error area absent; spec/02 §4, gap G-8)
}

// Error uses the text format of design §2.5 (spec/05 §2).
func (e *EndError) Error() string {
	cat := Classify(e)
	var s string
	if e.Frame == F1E {
		s = fmt.Sprintf("melsec: 1E end code %02XH", e.End)
		if e.End == 0x5B {
			s += fmt.Sprintf(" abnormal %02XH", e.Abnormal)
		}
		s += fmt.Sprintf(" (%s) cmd=%02XH", cat, e.Cmd)
	} else {
		r := e.Route
		s = fmt.Sprintf("melsec: end code %04XH (%s) cmd=%04X sub=%04X station=%02X/%02X/%04X/%02X",
			e.End, cat, e.Cmd, e.Sub, r.Network, r.Station, r.ModuleIO, r.Multidrop)
		if e.Sent {
			s += " (sent)"
		}
	}
	if cat == CatWriteRefused {
		s += " see guides/plc-setup.md"
	}
	return s
}

// TransportError is a failure below the protocol: Op is dial, write, read or timeout.
type TransportError struct {
	Op  string
	Err error
}

func (e *TransportError) Error() string { return "melsec: " + e.Op + ": " + e.Err.Error() }

// Unwrap lets errors.Is find ErrBackoff and net errors.
func (e *TransportError) Unwrap() error { return e.Err }
