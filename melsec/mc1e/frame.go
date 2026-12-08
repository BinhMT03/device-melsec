// SPDX-License-Identifier: Apache-2.0

// Package mc1e is a pure codec for the MC protocol 1E frame, binary code, as served by the FX3U-ENET-ADP
// [FX3-ADP §7 p.53; spec/02 §7]. No I/O: callers frame the stream with RequestLen and ResponseLen.
package mc1e

import (
	"encoding/binary"
	"fmt"
)

// Command is the 1E subheader of a request (b7 = 0); the response carries it with b7 set.
type Command byte

const (
	ReadBits   Command = 0x00 // batch read, bit units [FX3-ADP §7.5.2 p.72]
	ReadWords  Command = 0x01 // batch read, word units [FX3-ADP §7.5.5 p.78]
	WriteBits  Command = 0x02 // batch write, bit units [FX3-ADP §7.5.3 p.74]
	WriteWords Command = 0x03 // batch write, word units [FX3-ADP §7.5.6 p.82]
	ReadModel  Command = 0x15 // PLC model name read, request 4 bytes [FX3-ADP §7.6.3 p.90]
)

// OwnPC is the fixed PC number of the ADP [FX3-ADP §7.3.3 p.60].
const OwnPC byte = 0xFF

// Request is one 1E request. Timer is in units of 250 ms, 0 = wait forever [FX3-ADP §7.3.3 p.60]. Points is the wire
// point count 1..256 (field 00H = 256) [FX3-ADP §7.5.2 p.72]; CN200+ counts 2 points per counter [FX3-ADP §7.5.5 p.80].
// ReadModel uses only Cmd, PC and Timer.
type Request struct {
	Cmd    Command
	PC     byte
	Timer  uint16
	Head   DeviceRef
	Points int
	Data   []byte
}

// ErrKind classifies a DecodeError.
type ErrKind uint8

const (
	KindShort ErrKind = iota + 1
	KindCommand
	KindSubheader
	KindDevice
	KindLength
)

// DecodeError reports a frame that cannot be decoded; Off is the byte offset of the fault.
type DecodeError struct {
	Kind ErrKind
	Off  int
	Msg  string
}

func (e *DecodeError) Error() string { return fmt.Sprintf("mc1e: %s (offset %d)", e.Msg, e.Off) }

const hdrLen = 12 // subheader, PC, timer 2, device number 4, device code 2, points, fixed 00H [FX3-ADP §7.3.3 p.60]

// DataLen is the data size in bytes for n points: 4 bits per point for bit units, 2 bytes for word units,
// 2 for ReadModel (model code + 00H) [FX3-ADP §7.3.4 p.66-67; §7.6.3 p.90].
func DataLen(cmd Command, n int) int {
	switch cmd {
	case ReadBits, WriteBits:
		return (n + 1) / 2
	case ReadWords, WriteWords:
		return 2 * n
	case ReadModel:
		return 2
	}
	return 0
}

// WriteLen is the write data size a request must carry; 0 for commands without write data.
func WriteLen(cmd Command, n int) int {
	if cmd == WriteBits || cmd == WriteWords {
		return DataLen(cmd, n)
	}
	return 0
}

// EncodeRequest builds the request bytes. The device is not range-checked here (see Check).
func EncodeRequest(r Request) ([]byte, error) {
	if r.Cmd == ReadModel {
		return binary.LittleEndian.AppendUint16([]byte{byte(ReadModel), r.PC}, r.Timer), nil
	}
	if r.Cmd > WriteWords {
		return nil, &DecodeError{Kind: KindCommand, Msg: "command not supported"}
	}
	if r.Points < 1 || r.Points > 256 {
		return nil, &DecodeError{Kind: KindLength, Off: 10, Msg: "points outside 1..256"}
	}
	if r.Head.Dev.Code == 0 {
		return nil, &DecodeError{Kind: KindDevice, Off: 4, Msg: "no device"}
	}
	if len(r.Data) != WriteLen(r.Cmd, r.Points) {
		return nil, &DecodeError{Kind: KindLength, Off: hdrLen, Msg: "write data length does not match the points"}
	}
	b := binary.LittleEndian.AppendUint16([]byte{byte(r.Cmd), r.PC}, r.Timer)
	b = appendDevice(b, r.Head)
	b = append(b, byte(r.Points), 0) //nolint:gosec // G115: 1..256 checked above; 256 -> 00H
	return append(b, r.Data...), nil
}

// RequestLen gives the total request length from at least 12 prefix bytes (server framing). Subheaders above 03H,
// including 15H, are rejected: a server answers them with end code 50H (spec/02 §7).
func RequestLen(prefix []byte) (int, error) {
	if len(prefix) > 0 && prefix[0] > byte(WriteWords) {
		return 0, &DecodeError{Kind: KindCommand, Msg: "subheader above 03H"}
	}
	if len(prefix) < hdrLen {
		return 0, &DecodeError{Kind: KindShort, Msg: "request prefix shorter than 12 bytes"}
	}
	return hdrLen + WriteLen(Command(prefix[0]), points(prefix[10])), nil
}

func points(b byte) int {
	if b == 0 {
		return 256
	}
	return int(b)
}

// DecodeRequest parses exactly one request. PC and Timer are taken as sent.
func DecodeRequest(b []byte) (Request, error) {
	if len(b) == 0 {
		return Request{}, &DecodeError{Kind: KindShort, Msg: "empty request"}
	}
	if b[0] == byte(ReadModel) {
		if len(b) != 4 {
			return Request{}, &DecodeError{Kind: KindLength, Msg: "15H request is 4 bytes"}
		}
		return Request{Cmd: ReadModel, PC: b[1], Timer: uint16(b[2]) | uint16(b[3])<<8}, nil
	}
	if b[0] > byte(WriteWords) {
		return Request{}, &DecodeError{Kind: KindCommand, Msg: "subheader above 03H"}
	}
	if len(b) < hdrLen {
		return Request{}, &DecodeError{Kind: KindShort, Msg: "request shorter than 12 bytes"}
	}
	dev, ok := lookupCode(uint16(b[8]) | uint16(b[9])<<8)
	if !ok {
		return Request{}, &DecodeError{Kind: KindDevice, Off: 8, Msg: "unknown device code"}
	}
	if b[11] != 0 {
		return Request{}, &DecodeError{Kind: KindLength, Off: 11, Msg: "fixed byte is not 00H"}
	}
	r := Request{
		Cmd:    Command(b[0]),
		PC:     b[1],
		Timer:  uint16(b[2]) | uint16(b[3])<<8,
		Head:   DeviceRef{dev, uint32(b[4]) | uint32(b[5])<<8 | uint32(b[6])<<16 | uint32(b[7])<<24},
		Points: points(b[10]),
	}
	if len(b) != hdrLen+WriteLen(r.Cmd, r.Points) {
		return Request{}, &DecodeError{Kind: KindLength, Off: hdrLen, Msg: "request length does not match the points"}
	}
	r.Data = append([]byte(nil), b[hdrLen:]...)
	return r, nil
}

// Response is one 1E response. Cmd is the request command (the wire byte has b7 set).
type Response struct {
	Cmd      Command
	End      byte
	Abnormal byte // only when End == EndPLC
	Data     []byte
}

// ResponseLen gives the total response length from at least 2 prefix bytes (client framing): OK = 2 + data,
// 5BH = 4 [FX3-ADP §10.3.3 p.161], any other end code = 2 [FX3-ADP §7.3.3 p.61].
func ResponseLen(req Request, prefix []byte) (int, error) {
	if len(prefix) < 2 {
		return 0, &DecodeError{Kind: KindShort, Msg: "response prefix shorter than 2 bytes"}
	}
	switch prefix[1] {
	case EndOK:
		return 2 + DataLen(req.Cmd, req.Points)*readFlag(req.Cmd), nil
	case EndPLC:
		return 4, nil
	}
	return 2, nil
}

// readFlag is 1 for commands whose OK response carries data (00H, 01H, 15H).
func readFlag(c Command) int {
	if c == ReadBits || c == ReadWords || c == ReadModel {
		return 1
	}
	return 0
}

// DecodeResponse parses exactly one response to req; the subheader must be the request command with b7 set.
func DecodeResponse(req Request, b []byte) (Response, error) {
	n, err := ResponseLen(req, b)
	if err != nil {
		return Response{}, err
	}
	if b[0] != byte(req.Cmd)|0x80 {
		return Response{}, &DecodeError{Kind: KindSubheader, Msg: "subheader does not match the request"}
	}
	if len(b) != n {
		return Response{}, &DecodeError{Kind: KindLength, Off: 2, Msg: "response length does not match the end code"}
	}
	r := Response{Cmd: req.Cmd, End: b[1]}
	if r.End == EndPLC {
		r.Abnormal = b[2]
	} else if n > 2 {
		r.Data = append([]byte(nil), b[2:]...)
	}
	return r, nil
}

// EncodeResponse builds an OK response with read data.
func EncodeResponse(cmd Command, data []byte) []byte {
	return append([]byte{byte(cmd) | 0x80, EndOK}, data...)
}

// EncodeErrorResponse answers request subheader sub with end code end; EndPLC adds the abnormal code and 00H
// [FX3-ADP §7.3.2 p.59; §10.3.3 p.161].
func EncodeErrorResponse(sub byte, end, abnormal byte) []byte {
	b := []byte{sub | 0x80, end}
	if end == EndPLC {
		b = append(b, abnormal, 0)
	}
	return b
}

// Err returns nil for End == 00H, else an *EndError.
func (r Response) Err() error {
	if r.End == EndOK {
		return nil
	}
	return &EndError{Cmd: r.Cmd, End: r.End, Abnormal: r.Abnormal}
}
