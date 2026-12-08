// SPDX-License-Identifier: Apache-2.0

package plcsim

import (
	"time"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// Fault is returned by Options.OnRequest. The hook runs after decoding and before the rules (design §3.4).
type Fault struct {
	Delay    time.Duration // before replying (drives the monitoring-timer rule)
	Drop     bool          // read the request, send nothing
	Close    bool          // close the TCP connection after reading the request
	Raw      []byte        // send these bytes instead of the real response (garbage, truncation)
	Abnormal byte          // 1E only: abnormal code byte sent after end code 5BH
	EndCode  uint16        // force an error response with this code
}

// applyFault returns done=true when the fault replaces the reply.
func (s *Sim) applyFault(req slmp.Request, f Fault) (resp []byte, act action, done bool) {
	if f.Delay > 0 {
		d := f.Delay
		// S-23 [SLMP §4.1 p.25; IQR-ETH §3.5 p.454]: C05EH is sent at Timer x 250 ms; the command is not executed
		// (SIM-CHOICE: manuals do not say whether it ran, OQ-35).
		if lim := time.Duration(req.Timer) * 250 * time.Millisecond; s.o.Profile.HonourTimer && req.Timer != 0 && d > lim {
			time.Sleep(lim)
			return s.errResp(req, slmp.EndTimeout), actSend, true
		}
		time.Sleep(d)
	}
	switch {
	case f.Drop:
		return nil, actNone, true
	case f.Close:
		return nil, actClose, true
	case f.Raw != nil:
		return f.Raw, actSend, true
	case f.EndCode != 0:
		return s.errResp(req, f.EndCode), actSend, true
	}
	return nil, 0, false
}
