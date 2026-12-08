// SPDX-License-Identifier: Apache-2.0

package mc1e

import "fmt"

// 1E end codes (spec/05 §1.1); the response carries one byte, with 5BH an abnormal code byte and 00H follow.
const (
	EndOK        byte = 0x00 // normal completion [FX3-ADP §10.3.2 p.160]
	EndASCII     byte = 0x50 // subheader command/response type not supported [FX3-ADP §10.3.2 p.160]; L4 log 2026-11-26 (D0 50)
	EndNotHex    byte = 0x54 // ASCII data not convertible to binary [FX3-ADP §10.3.2 p.160]
	EndDevice    byte = 0x56 // device designation incorrect [FX3-ADP §10.3.2 p.160]
	EndPoints    byte = 0x57 // points, range end, odd CN200+ count or data length wrong [FX3-ADP §10.3.2 p.160]
	EndHead      byte = 0x58 // head number out of range, word device in bit command, head not multiple of 16 [FX3-ADP §10.3.2 p.160]
	EndPLC       byte = 0x5B // ADP-PLC communication failed or request not processable; abnormal code follows [FX3-ADP §10.3.3 p.161]
	EndTimeout   byte = 0x60 // ADP-PLC time exceeded the monitoring timer [FX3-ADP §10.3.2 p.160]
	AbnPCNo      byte = 0x10 // PC No. not FFH [FX3-ADP §10.3.3 p.161]; L4 log 2026-11-26 (81 5B 10 00)
	AbnMode      byte = 0x11 // mode error, communicate again [FX3-ADP §10.3.3 p.161]
	AbnRemoteErr byte = 0x18 // remote error [FX3-ADP §10.3.3 p.161]
)

// EndError is a non-zero end code returned by the ADP.
type EndError struct {
	Cmd      Command
	End      byte
	Abnormal byte // only when End == EndPLC
}

func (e *EndError) Error() string {
	if e.End == EndPLC {
		return fmt.Sprintf("melsec: 1E end code %02XH abnormal %02XH cmd=%02XH", e.End, e.Abnormal, byte(e.Cmd))
	}
	return fmt.Sprintf("melsec: 1E end code %02XH cmd=%02XH", e.End, byte(e.Cmd))
}
