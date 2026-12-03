// SPDX-License-Identifier: Apache-2.0

// Package plcsim is an in-process SLMP/MC PLC simulator for test level L2 (docs/design/plc-simulator.md).
// It reproduces our reading of the manuals, not PLC behaviour: every SIM-CHOICE comment marks a case the manuals do
// not document. Passing against it proves "passes L2", never "works on PLC X".
package plcsim

import (
	"fmt"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// Profile describes one PLC family/module (design §3.2).
type Profile struct {
	Name        string
	Family      slmp.Family
	Frames      []slmp.Frame   // frames the port serves
	Styles      []slmp.Style   // subcommand styles accepted
	Devices     map[string]int // symbol -> points of memory; absent = device not on this family
	MaxConns    int            // TCP connections
	HonourTimer bool           // monitoring timer applied (C05EH on expiry)
	RunWriteEnd uint16         // end code for a write refused in RUN
	PwLen       [2]int         // remote password min/max length
	Type        slmp.TypeName  // 0101 answer (S-29); field added to the design's struct
	MC1E        mc1e.Model     // non-zero: the port speaks the 1E frame (fx3, design mc1e-codec §3.1)
}

// Device groups per family: spec/04 §4 [SLMP §5.2 p.36-37; MC §8.1 p.68; IQR-APP §22.1 p.374-375; FX5 §38.2 p.625-626].
var (
	commonDevs = []string{"X", "Y", "M", "L", "F", "B", "D", "W", "SM", "SD", "SB", "SW", "Z", "R",
		"TS", "TC", "TN", "STS", "STC", "STN", "CS", "CC", "CN", "S"}
	qlDevs  = []string{"V", "DX", "DY", "ZR"}
	iqrDevs = []string{"LTS", "LTC", "LTN", "LSTS", "LSTC", "LSTN", "LCS", "LCC", "LCN", "LZ", "RD"}
)

// Preset returns "iqr", "q", "l", "fx5" or "fx3". Memory sizes are a DECISION, not PLC facts (spec/04 §4: ranges are
// parameter dependent): 8192 points per device, 65536 for D/W/R/ZR (design §3.2).
func Preset(name string) (Profile, error) {
	p := Profile{Name: name, Frames: []slmp.Frame{slmp.Frame3E}, Styles: []slmp.Style{slmp.StyleQL},
		MaxConns: 16, RunWriteEnd: slmp.EndWriteInRun, PwLen: [2]int{4, 4}}
	names := append(append([]string(nil), commonDevs...), qlDevs...)
	switch name {
	case "fx3":
		return presetFX3(), nil
	case "iqr":
		p.Family = slmp.IQR
		p.Frames = []slmp.Frame{slmp.Frame3E, slmp.Frame4E} // SIM-CHOICE: 4E on the iQ-R port (OQ-02)
		p.Styles = []slmp.Style{slmp.StyleQL, slmp.StyleIQR}
		p.HonourTimer = true    // [IQR-ETH §3.5 p.454]
		p.PwLen = [2]int{6, 32} // [SLMP §5.7 p.142]
		// SIM-CHOICE: iQ-R write-in-RUN end code 0055H is the QnU code (OQ-24).
		p.Type = slmp.TypeName{Name: "R04CPU", Code: 0x4800} // [SLMP p.139-141]
		names = append(names, iqrDevs...)
	case "q":
		p.Family = slmp.Q
		p.Type = slmp.TypeName{Name: "Q03UDVCPU", Code: 0x0366} // [SLMP p.139-141]
	case "l":
		p.Family = slmp.L
		// SIM-CHOICE: L CPU built-in port ignores the monitoring timer (gap G-D).
		p.Type = slmp.TypeName{Name: "L06CPU", Code: 0x0544} // [SLMP p.139-141]
	case "fx5":
		p.Family = slmp.IQF
		p.MaxConns = 8          // [FX5 §2.1 p.27]
		p.PwLen = [2]int{6, 32} // [FX5 §13.2 p.246]
		// SIM-CHOICE: FX5 ignores the monitoring timer (OQ-35); write-in-RUN code 0055H (OQ-24).
		// SIM-CHOICE: FX5 answers 0101 with "FX5UCPU"/0000H (OQ-09); LC*/LZ not offered (OQ-15).
		p.Type = slmp.TypeName{Name: "FX5UCPU", Code: 0}
		names = commonDevs
	default:
		return Profile{}, fmt.Errorf("plcsim: unknown preset %q", name)
	}
	p.Devices = map[string]int{}
	for _, n := range names {
		p.Devices[n] = 8192
	}
	for _, n := range []string{"D", "W", "R", "ZR"} {
		if _, ok := p.Devices[n]; ok {
			p.Devices[n] = 65536
		}
	}
	return p, nil
}
