// SPDX-License-Identifier: Apache-2.0

package slmp

// Command bodies of the v1 set (spec/03 §2).

type Body interface {
	Command() uint16
	Subcommand(s Style) uint16
	Append(dst []byte, c DataCode, s Style) ([]byte, error)
}

// subcmd: 0000 word / 0001 bit (Q/L style), 0002 word / 0003 bit (iQ-R style) [SLMP §5.2 p.36, 46].
func subcmd(bits bool, s Style) uint16 {
	v := uint16(s) * 2
	if bits {
		v++
	}
	return v
}

func NewRequest(h Header, timer uint16, s Style, b Body) (Request, error) {
	data, err := b.Append(nil, h.Code, s)
	if err != nil {
		return Request{}, err
	}
	return Request{h, timer, b.Command(), b.Subcommand(s), data}, nil
}

// BatchRead is 0401: device, number of points (2 B / 4 chars) [SLMP §5.2 p.46-50].
type BatchRead struct {
	Head   DeviceRef
	Points uint16
	Bits   bool
}

func (BatchRead) Command() uint16             { return 0x0401 }
func (b BatchRead) Subcommand(s Style) uint16 { return subcmd(b.Bits, s) }
func (b BatchRead) Append(dst []byte, c DataCode, s Style) ([]byte, error) {
	dst, err := AppendDevice(dst, b.Head, c, s)
	return put(dst, uint32(b.Points), 2, c), err
}

// BatchWrite is 1401: as 0401 plus write data [SLMP §5.2 p.51-53].
type BatchWrite struct {
	Head    DeviceRef
	Bits    bool
	BitVals []bool
	Words   []uint16
}

func (BatchWrite) Command() uint16             { return 0x1401 }
func (b BatchWrite) Subcommand(s Style) uint16 { return subcmd(b.Bits, s) }
func (b BatchWrite) Append(dst []byte, c DataCode, s Style) ([]byte, error) {
	n := len(b.Words)
	if b.Bits {
		n = len(b.BitVals)
	}
	if n > 0xFFFF {
		return nil, derr(KindBody, 0, "too many points")
	}
	dst, err := AppendDevice(dst, b.Head, c, s)
	if err != nil {
		return nil, err
	}
	dst = put(dst, uint32(n), 2, c)
	if b.Bits {
		return AppendBits(dst, b.BitVals, c), nil
	}
	return AppendWords(dst, b.Words, c), nil
}

func appendCount(dst []byte, n int, c DataCode) ([]byte, error) {
	if n > 0xFF { // access point counts are 1 B / 2 chars [SLMP §5.2 p.45]
		return nil, derr(KindBody, 0, "more than 255 access points")
	}
	return put(dst, uint32(n), 1, c), nil //nolint:gosec // G115: n <= 0xFF checked above
}

// RandomRead is 0403: word access points, double word access points (1 B each), word devices, double word devices
// [SLMP §5.2 p.54-58]. Only subcommands 0000/0002 exist for it [SLMP §5.2 p.54].
type RandomRead struct{ Words, DWords []DeviceRef }

func (RandomRead) Command() uint16           { return 0x0403 }
func (RandomRead) Subcommand(s Style) uint16 { return subcmd(false, s) }
func (b RandomRead) Append(dst []byte, c DataCode, s Style) (_ []byte, err error) {
	if dst, err = appendCount(dst, len(b.Words), c); err != nil {
		return nil, err
	}
	if dst, err = appendCount(dst, len(b.DWords), c); err != nil {
		return nil, err
	}
	for _, d := range append(append([]DeviceRef(nil), b.Words...), b.DWords...) {
		if dst, err = AppendDevice(dst, d, c, s); err != nil {
			return nil, err
		}
	}
	return dst, nil
}

// BitPoint: set/reset is 1 B (0001) or 2 B (0003), ASCII 2 / 4 chars; ON = 1, OFF = 0 [SLMP §5.2 p.59-60].
type BitPoint struct {
	Dev DeviceRef
	On  bool
}
type WordPoint struct {
	Dev DeviceRef
	Val uint16
}
type DWordPoint struct {
	Dev DeviceRef
	Val uint32
}

// RandomWriteBits is 1402 in bit units (0001/0003) [SLMP §5.2 p.58-60].
type RandomWriteBits struct{ Points []BitPoint }

func (RandomWriteBits) Command() uint16           { return 0x1402 }
func (RandomWriteBits) Subcommand(s Style) uint16 { return subcmd(true, s) }
func (b RandomWriteBits) Append(dst []byte, c DataCode, s Style) (_ []byte, err error) {
	if dst, err = appendCount(dst, len(b.Points), c); err != nil {
		return nil, err
	}
	n, _ := devWidths(s) // set/reset has the width of the device code [SLMP §5.2 p.60]
	for _, p := range b.Points {
		if dst, err = AppendDevice(dst, p.Dev, c, s); err != nil {
			return nil, err
		}
		var v uint32
		if p.On {
			v = 1
		}
		dst = put(dst, v, n, c)
	}
	return dst, nil
}

// RandomWriteWords is 1402 in word units (0000/0002): word points, double word points, then device + value
// [SLMP §5.2 p.58-61].
type RandomWriteWords struct {
	Words  []WordPoint
	DWords []DWordPoint
}

func (RandomWriteWords) Command() uint16           { return 0x1402 }
func (RandomWriteWords) Subcommand(s Style) uint16 { return subcmd(false, s) }
func (b RandomWriteWords) Append(dst []byte, c DataCode, s Style) (_ []byte, err error) {
	if dst, err = appendCount(dst, len(b.Words), c); err != nil {
		return nil, err
	}
	if dst, err = appendCount(dst, len(b.DWords), c); err != nil {
		return nil, err
	}
	for _, p := range b.Words {
		if dst, err = AppendDevice(dst, p.Dev, c, s); err != nil {
			return nil, err
		}
		dst = put(dst, uint32(p.Val), 2, c)
	}
	for _, p := range b.DWords {
		if dst, err = AppendDevice(dst, p.Dev, c, s); err != nil {
			return nil, err
		}
		dst = put(dst, p.Val, 4, c)
	}
	return dst, nil
}

// ReadTypeName is 0101, subcommand 0000, no request data [SLMP p.138].
type ReadTypeName struct{}

func (ReadTypeName) Command() uint16                                        { return 0x0101 }
func (ReadTypeName) Subcommand(Style) uint16                                { return 0 }
func (ReadTypeName) Append(dst []byte, _ DataCode, _ Style) ([]byte, error) { return dst, nil }

// RemotePassword is 1631 (lock) / 1630 (unlock), subcommand 0000: length (2 B / 4 chars) + password as ASCII bytes
// even in binary [SLMP §5.7 p.142-146].
type RemotePassword struct {
	Lock     bool
	Password string
}

func (b RemotePassword) Command() uint16 {
	if b.Lock {
		return 0x1631
	}
	return 0x1630
}
func (RemotePassword) Subcommand(Style) uint16 { return 0 }
func (b RemotePassword) Append(dst []byte, c DataCode, _ Style) ([]byte, error) {
	if len(b.Password) > 0xFFFF {
		return nil, derr(KindBody, 0, "password too long")
	}
	return append(put(dst, uint32(len(b.Password)), 2, c), b.Password...), nil //nolint:gosec // G115: length <= 0xFFFF checked above
}

// ParseBody is the server-side decode of r.Data; the Style comes from the subcommand. The request data must be
// consumed exactly.
func ParseBody(r Request) (Body, Style, error) {
	rd := &reader{b: r.Data, c: r.Code}
	sub := r.Subcommand
	s, bits := Style(sub>>1), sub&1 == 1 //nolint:gosec // G115: sub <= 3 is checked below before s is used
	switch r.Command {
	case 0x0401, 0x1401, 0x1402:
		if sub > 3 {
			return nil, 0, derr(KindCommand, 0, "unsupported subcommand")
		}
	case 0x0403:
		if sub != 0 && sub != 2 {
			return nil, 0, derr(KindCommand, 0, "unsupported subcommand")
		}
	case 0x0101, 0x1630, 0x1631:
		s = StyleQL
		if sub != 0 {
			return nil, 0, derr(KindCommand, 0, "unsupported subcommand")
		}
	default:
		return nil, 0, derr(KindCommand, 0, "unsupported command")
	}
	var body Body
	switch r.Command {
	case 0x0401:
		h := rd.device(s)
		body = BatchRead{h, uint16(rd.num(2)), bits} //nolint:gosec // G115: num(2) reads 2 bytes
	case 0x1401:
		h := rd.device(s)
		n := int(rd.num(2))
		if rd.err != nil {
			return nil, 0, rd.err
		}
		w := BatchWrite{Head: h, Bits: bits}
		var err error
		if bits {
			w.BitVals, err = ParseBits(rd.rest(), n, r.Code)
		} else {
			w.Words, err = ParseWords(rd.rest(), n, r.Code)
		}
		if err != nil {
			return nil, 0, err
		}
		rd.off = len(rd.b)
		body = w
	case 0x0403:
		nw, nd := int(rd.num(1)), int(rd.num(1))
		var rr RandomRead
		for i := 0; i < nw+nd && rd.err == nil; i++ {
			if d := rd.device(s); i < nw {
				rr.Words = append(rr.Words, d)
			} else {
				rr.DWords = append(rr.DWords, d)
			}
		}
		body = rr
	case 0x1402:
		body = parseRandomWrite(rd, s, bits)
	case 0x0101:
		body = ReadTypeName{}
	default: // 1630 / 1631
		n := int(rd.num(2))
		if rd.err == nil && len(rd.rest()) != n {
			return nil, 0, derr(KindBody, rd.off, "password length does not match")
		}
		body = RemotePassword{r.Command == 0x1631, string(rd.rest())}
		rd.off = len(rd.b)
	}
	if err := rd.done(); err != nil {
		return nil, 0, err
	}
	return body, s, nil
}

func parseRandomWrite(rd *reader, s Style, bits bool) Body {
	if bits {
		w := RandomWriteBits{}
		n, _ := devWidths(s)
		for i, cnt := 0, int(rd.num(1)); i < cnt && rd.err == nil; i++ {
			d := rd.device(s)
			v := rd.num(n)
			if v > 1 && rd.err == nil {
				rd.err = derr(KindBody, rd.off, "set/reset is not 0 or 1")
			}
			w.Points = append(w.Points, BitPoint{d, v == 1})
		}
		return w
	}
	w := RandomWriteWords{}
	nw, nd := int(rd.num(1)), int(rd.num(1))
	for i := 0; i < nw && rd.err == nil; i++ {
		d := rd.device(s)
		w.Words = append(w.Words, WordPoint{d, uint16(rd.num(2))}) //nolint:gosec // G115: num(2) reads 2 bytes
	}
	for i := 0; i < nd && rd.err == nil; i++ {
		d := rd.device(s)
		w.DWords = append(w.DWords, DWordPoint{d, rd.num(4)})
	}
	return w
}
