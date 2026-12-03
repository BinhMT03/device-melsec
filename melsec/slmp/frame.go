// SPDX-License-Identifier: Apache-2.0

// Package slmp is a pure codec for the SLMP / MC protocol 3E and 4E frames
// (binary and ASCII). It does no I/O: stdlib only, no net/os/time.
package slmp

import "strconv"

type Frame uint8    // Frame3E, Frame4E                                       [SLMP §4.1 p.19]
type DataCode uint8 // Binary, ASCII                                          [SLMP §4.1 p.19-25]
type Style uint8    // StyleQL (subcommands 0000/0001), StyleIQR (0002/0003)  [SLMP §5.2 p.36]

const (
	Frame3E Frame = iota
	Frame4E
)

const (
	Binary DataCode = iota
	ASCII
)

const (
	StyleQL Style = iota
	StyleIQR
)

// ErrKind classifies a DecodeError. The codec never picks an end code; the simulator maps kinds to end codes.
type ErrKind uint8

const (
	KindShort     ErrKind = iota + 1 // truncated
	KindLength                       // length field != bytes present
	KindSubheader                    // unknown subheader
	KindHex                          // ASCII char not 0-9A-F
	KindCommand                      // unknown command/subcommand
	KindDevice                       // unknown device code
	KindBody                         // body malformed or not consumed exactly
)

// DecodeError is the only error type returned by the package.
type DecodeError struct {
	Kind   ErrKind
	Offset int
	Msg    string
}

func (e *DecodeError) Error() string {
	return "slmp: " + e.Msg + " (kind " + strconv.Itoa(int(e.Kind)) + ", offset " + strconv.Itoa(e.Offset) + ")"
}

func derr(k ErrKind, off int, msg string) *DecodeError { return &DecodeError{k, off, msg} }

// Route is the access route, request fields 2-5 [SLMP §4.1 p.20-23].
type Route struct {
	Network   uint8  // 00H own network                      [SLMP §4.1 p.20]
	Station   uint8  // FFH own station                      [SLMP §4.1 p.20]
	ModuleIO  uint16 // 03FFH own station CPU                [SLMP §4.1 p.21-22]
	Multidrop uint8  // 00H                                  [SLMP §4.1 p.23]
}

// OwnStation is the access route to the connected station's own CPU [SLMP §4.1 p.20-23].
var OwnStation = Route{0x00, 0xFF, 0x03FF, 0x00}

type Header struct {
	Frame  Frame
	Code   DataCode
	Serial uint16 // 4E only; echoed in the response [SLMP §4.2 p.27]
	Route  Route
}

type Request struct {
	Header
	Timer      uint16 // x 250 ms, 0 = unlimited [SLMP §4.1 p.25]
	Command    uint16
	Subcommand uint16
	Data       []byte // request data, already in the wire data code
}

type Response struct {
	Header
	EndCode uint16   // 0 = success [SLMP §4.2 p.29]
	Data    []byte   // response data (wire form) when EndCode == 0, or when an error body is too short for Err
	Err     *ErrInfo // set when EndCode != 0 and the length allows (spec/02 §4)
}

// ErrInfo is the error information area [SLMP §4.2 p.26, 29; FX5 §37.1 p.578, 580].
type ErrInfo struct {
	Route      Route
	Command    uint16
	Subcommand uint16
	Extra      []byte // "response data when failed (when defined by command)"; may be empty
}

// --- primitives: one numeric field is n bytes binary (little endian) or 2n upper-case hex chars (upper digit first)
// [SLMP §4.1 p.19-25: "send the data in order from the lower byte" / "from the upper byte"].

const hexd = "0123456789ABCDEF"

func width(n int, c DataCode) int {
	if c == ASCII {
		return 2 * n
	}
	return n
}

func put(dst []byte, v uint32, n int, c DataCode) []byte {
	if c == ASCII {
		for i := 2*n - 1; i >= 0; i-- {
			dst = append(dst, hexd[v>>(4*uint(i))&0xF])
		}
		return dst
	}
	for i := 0; i < n; i++ {
		dst = append(dst, byte(v>>(8*uint(i)))) //nolint:gosec // G115: byte extraction after a shift
	}
	return dst
}

func unhex(ch byte) int {
	switch {
	case ch >= '0' && ch <= '9':
		return int(ch - '0')
	case ch >= 'A' && ch <= 'F':
		return int(ch-'A') + 10
	}
	return -1
}

func get(b []byte, off, n int, c DataCode) (uint32, error) {
	w := width(n, c)
	if len(b)-off < w {
		return 0, derr(KindShort, off, "truncated field")
	}
	var v uint32
	if c == ASCII {
		for _, ch := range b[off : off+w] {
			d := unhex(ch)
			if d < 0 {
				return 0, derr(KindHex, off, "ASCII character is not 0-9A-F")
			}
			v = v<<4 | uint32(d) //nolint:gosec // G115: d >= 0 checked above
		}
		return v, nil
	}
	for i := n - 1; i >= 0; i-- {
		v = v<<8 | uint32(b[off+i])
	}
	return v, nil
}

// reader consumes consecutive fields; offsets in errors are relative to b.
type reader struct {
	b   []byte
	c   DataCode
	off int
	err error // sticky: after the first failure every read returns zero
}

func (r *reader) num(n int) uint32 {
	if r.err != nil {
		return 0
	}
	v, err := get(r.b, r.off, n, r.c)
	if err != nil {
		r.err = err
		return 0
	}
	r.off += width(n, r.c)
	return v
}

func (r *reader) device(s Style) DeviceRef {
	if r.err != nil {
		return DeviceRef{}
	}
	d, n, err := ParseDevice(r.b[r.off:], r.c, s)
	if err != nil {
		if de, ok := err.(*DecodeError); ok {
			de.Offset += r.off
		}
		r.err = err
		return DeviceRef{}
	}
	r.off += n
	return d
}

func (r *reader) route() Route {
	return Route{uint8(r.num(1)), uint8(r.num(1)), uint16(r.num(2)), uint8(r.num(1))} //nolint:gosec // G115: num(n) reads n bytes
}

func (r *reader) rest() []byte { return r.b[r.off:] }

func (r *reader) done() error {
	if r.err != nil {
		return r.err
	}
	if r.off != len(r.b) {
		return derr(KindBody, r.off, "unconsumed request data")
	}
	return nil
}

func appendRoute(dst []byte, t Route, c DataCode) []byte {
	dst = put(dst, uint32(t.Network), 1, c)
	dst = put(dst, uint32(t.Station), 1, c)
	dst = put(dst, uint32(t.ModuleIO), 2, c)
	return put(dst, uint32(t.Multidrop), 1, c)
}

// Subheaders: 3E request 50 00, response D0 00; 4E request 54 00 + serial + 00 00, response D4 00 + serial + 00 00
// [SLMP §4.1 p.19; §4.2 p.27]. ASCII is the same bytes as hex text ("5000", "D000", "5400"+serial+"0000").
const (
	sub3E, sub4E, respBit = 0x50, 0x54, 0x80
)

// Sniff identifies the frame, data code and direction from the first 2 bytes (binary) or 4 chars (ASCII).
func Sniff(b []byte) (f Frame, c DataCode, resp bool, err error) {
	if len(b) < 2 {
		return 0, 0, false, derr(KindShort, 0, "need 2 bytes")
	}
	var sh uint32
	if b[1] == 0 {
		sh = uint32(b[0])
	} else {
		if len(b) < 4 {
			return 0, 0, false, derr(KindShort, 0, "need 4 characters")
		}
		if b[2] != '0' || b[3] != '0' {
			return 0, 0, false, derr(KindSubheader, 0, "unknown subheader")
		}
		v, e := get(b, 0, 1, ASCII)
		if e != nil {
			return 0, 0, false, derr(KindSubheader, 0, "unknown subheader")
		}
		sh, c = v, ASCII
	}
	resp = sh&respBit != 0
	switch sh &^ respBit {
	case sub3E:
		return Frame3E, c, resp, nil
	case sub4E:
		return Frame4E, c, resp, nil
	}
	return 0, 0, false, derr(KindSubheader, 0, "unknown subheader")
}

// PrefixLen is the number of bytes up to and including the length field:
// 3E binary 9, 4E binary 13, ASCII twice that (spec/02 §2 offset table, derived from [SLMP §4.1 p.19-24]).
func PrefixLen(f Frame, c DataCode) int {
	n := 9
	if f == Frame4E {
		n = 13
	}
	return width(n, c)
}

// MessageLen returns the whole message length from its prefix (TCP readers use it to reassemble; spec/02 §6).
func MessageLen(prefix []byte) (int, error) {
	f, c, _, err := Sniff(prefix)
	if err != nil {
		return 0, err
	}
	pl := PrefixLen(f, c)
	if len(prefix) < pl {
		return 0, derr(KindShort, len(prefix), "prefix truncated")
	}
	l, err := get(prefix, pl-width(2, c), 2, c)
	if err != nil {
		return 0, err
	}
	return pl + int(l), nil
}

func appendHeader(dst []byte, h Header, resp bool, length int) []byte {
	sh := uint32(sub3E)
	if h.Frame == Frame4E {
		sh = sub4E
	}
	if resp {
		sh |= respBit
	}
	dst = put(dst, sh, 1, h.Code)
	dst = put(dst, 0, 1, h.Code)
	if h.Frame == Frame4E {
		dst = put(dst, uint32(h.Serial), 2, h.Code)
		dst = put(dst, 0, 2, h.Code)
	}
	dst = appendRoute(dst, h.Route, h.Code)
	return put(dst, uint32(length), 2, h.Code) //nolint:gosec // G115: EncodeRequest checks <= 0xFFFF; responses are bounded by the caller (see EncodeResponse shortcut)
}

// parseHeader decodes the prefix and checks the length field against the bytes present.
func parseHeader(b []byte, wantResp bool) (h Header, length int, err error) {
	f, c, resp, err := Sniff(b)
	if err != nil {
		return
	}
	if resp != wantResp {
		return h, 0, derr(KindSubheader, 0, "request/response subheader mismatch")
	}
	h.Frame, h.Code = f, c
	pl := PrefixLen(f, c)
	if len(b) < pl {
		return h, 0, derr(KindShort, len(b), "prefix truncated")
	}
	off := width(2, c)
	if f == Frame4E {
		v, e := get(b, off, 2, c)
		if e != nil {
			return h, 0, e
		}
		h.Serial = uint16(v) //nolint:gosec // G115: num(2) reads 2 bytes
		if z, e := get(b, off+width(2, c), 2, c); e != nil || z != 0 {
			return h, 0, derr(KindSubheader, off+width(2, c), "4E fixed value is not 0000")
		}
		off += width(4, c)
	}
	rd := &reader{b: b, c: c, off: off}
	h.Route = rd.route()
	l := rd.num(2)
	if rd.err != nil {
		return h, 0, rd.err
	}
	if len(b) != pl+int(l) {
		return h, 0, derr(KindLength, pl-width(2, c), "length field does not match bytes present")
	}
	return h, int(l), nil
}

func clone(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return append([]byte(nil), b...)
}

// EncodeRequest builds the request; the length counts from the monitoring timer to the end of the data
// [SLMP §4.1 p.24] (in ASCII one character is one byte).
func EncodeRequest(r Request) ([]byte, error) {
	if r.Frame > Frame4E || r.Code > ASCII {
		return nil, derr(KindSubheader, 0, "invalid frame or data code")
	}
	n := width(6, r.Code) + len(r.Data)
	if n > 0xFFFF {
		return nil, derr(KindLength, 0, "request data too long for the length field")
	}
	dst := appendHeader(make([]byte, 0, PrefixLen(r.Frame, r.Code)+n), r.Header, false, n)
	dst = put(dst, uint32(r.Timer), 2, r.Code)
	dst = put(dst, uint32(r.Command), 2, r.Code)
	dst = put(dst, uint32(r.Subcommand), 2, r.Code)
	return append(dst, r.Data...), nil
}

// DecodeRequest is the server-side decode; the message must be exactly header + length bytes.
func DecodeRequest(b []byte) (Request, error) {
	h, l, err := parseHeader(b, false)
	if err != nil {
		return Request{}, err
	}
	pl := PrefixLen(h.Frame, h.Code)
	if l < width(6, h.Code) {
		return Request{}, derr(KindShort, pl, "request shorter than timer+command+subcommand")
	}
	rd := &reader{b: b, c: h.Code, off: pl}
	t, cmd, sub := rd.num(2), rd.num(2), rd.num(2)
	if rd.err != nil {
		return Request{}, rd.err
	}
	return Request{h, uint16(t), uint16(cmd), uint16(sub), clone(rd.rest())}, nil //nolint:gosec // G115: num(2) reads 2 bytes
}

// DecodeResponse is the client-side decode. With a non-zero end code the error information area (a-f, spec/02 §4)
// is parsed if the length allows; its absence is not an error.
func DecodeResponse(b []byte) (Response, error) {
	h, l, err := parseHeader(b, true)
	if err != nil {
		return Response{}, err
	}
	pl := PrefixLen(h.Frame, h.Code)
	if l < width(2, h.Code) {
		return Response{}, derr(KindLength, pl, "response shorter than the end code")
	}
	rd := &reader{b: b, c: h.Code, off: pl}
	end := rd.num(2)
	if rd.err != nil {
		return Response{}, rd.err
	}
	resp := Response{Header: h, EndCode: uint16(end)} //nolint:gosec // G115: num(2) reads 2 bytes
	if end == 0 || len(rd.rest()) < width(9, h.Code) {
		resp.Data = clone(rd.rest())
		return resp, nil
	}
	e := &ErrInfo{Route: rd.route()}
	e.Command, e.Subcommand = uint16(rd.num(2)), uint16(rd.num(2)) //nolint:gosec // G115: num(2) reads 2 bytes
	if rd.err != nil {
		return Response{}, rd.err
	}
	e.Extra = clone(rd.rest())
	resp.Err = e
	return resp, nil
}

// EncodeResponse builds a success response (end code 0000H) [SLMP §4.2 p.26-29]. Shortcut: len(data) must fit the
// 16-bit length field; the simulator's point limits keep it far below.
func EncodeResponse(h Header, data []byte) []byte {
	dst := appendHeader(nil, h, true, width(2, h.Code)+len(data))
	dst = put(dst, 0, 2, h.Code)
	return append(dst, data...)
}

// EncodeErrorResponse builds an error response: end code, route of the erroring station (a-d), the request's
// command and subcommand (e, f), then extra (g) [SLMP §4.2 p.29; FX5 §37.1 p.578, 580].
func EncodeErrorResponse(req Request, end uint16, at Route, extra []byte) []byte {
	c := req.Code
	dst := appendHeader(nil, req.Header, true, width(11, c)+len(extra))
	dst = put(dst, uint32(end), 2, c)
	dst = appendRoute(dst, at, c)
	dst = put(dst, uint32(req.Command), 2, c)
	dst = put(dst, uint32(req.Subcommand), 2, c)
	return append(dst, extra...)
}
