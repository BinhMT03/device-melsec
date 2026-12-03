// SPDX-License-Identifier: Apache-2.0

package slmp

// Value encoding shared by response data and write data [SLMP §5.2 p.41-43, 51].

// AppendBits: binary = 4 bits per point, first point in the upper nibble, odd count padded with 0 [SLMP §5.2 p.41];
// ASCII = one '0'/'1' per point [SLMP §5.2 p.41].
func AppendBits(dst []byte, v []bool, c DataCode) []byte {
	for i, on := range v {
		var d byte
		if on {
			d = 1
		}
		switch {
		case c == ASCII:
			dst = append(dst, '0'+d)
		case i%2 == 0:
			dst = append(dst, d<<4)
		default:
			dst[len(dst)-1] |= d
		}
	}
	return dst
}

func bitsLen(n int, c DataCode) int {
	if c == ASCII {
		return n
	}
	return (n + 1) / 2
}

func ParseBits(b []byte, n int, c DataCode) ([]bool, error) {
	if len(b) != bitsLen(n, c) {
		return nil, derr(KindBody, 0, "bit data length does not match the point count")
	}
	out := make([]bool, n)
	for i := range out {
		var d byte
		switch {
		case c == ASCII:
			d = b[i] - '0'
		case i%2 == 0:
			d = b[i/2] >> 4
		default:
			d = b[i/2] & 0xF
		}
		if d > 1 {
			return nil, derr(KindBody, i, "bit value is not 0 or 1")
		}
		out[i] = d == 1
	}
	return out, nil
}

// AppendWords: binary little endian, ASCII 4 hex chars upper digit first [SLMP §5.2 p.41-43].
func AppendWords(dst []byte, v []uint16, c DataCode) []byte {
	for _, w := range v {
		dst = put(dst, uint32(w), 2, c)
	}
	return dst
}

func ParseWords(b []byte, n int, c DataCode) ([]uint16, error) {
	if len(b) != n*width(2, c) {
		return nil, derr(KindBody, 0, "word data length does not match the point count")
	}
	out := make([]uint16, n)
	for i := range out {
		v, err := get(b, i*width(2, c), 2, c)
		if err != nil {
			return nil, err
		}
		out[i] = uint16(v) //nolint:gosec // G115: num(2) reads 2 bytes
	}
	return out, nil
}

// ParseRandomRead splits a 0403 response: word access data then double word access data; a double word is 2 words,
// low word first [SLMP §5.2 p.55, 57-58].
func ParseRandomRead(b []byte, nw, nd int, c DataCode) ([]uint16, []uint32, error) {
	if len(b) != nw*width(2, c)+nd*width(4, c) {
		return nil, nil, derr(KindBody, 0, "random read data length does not match the point counts")
	}
	rd := &reader{b: b, c: c}
	w := make([]uint16, nw)
	for i := range w {
		w[i] = uint16(rd.num(2)) //nolint:gosec // G115: num(2) reads 2 bytes
	}
	d := make([]uint32, nd)
	for i := range d {
		d[i] = rd.num(4)
	}
	return w, d, rd.done()
}

// TypeName is the 0101 response: 16 ASCII chars, space padded (ASCII bytes even in binary), then the model code
// [SLMP p.138-139, 141].
type TypeName struct {
	Name string
	Code uint16
}

func AppendTypeName(dst []byte, t TypeName, c DataCode) []byte {
	name := []byte(t.Name)
	if len(name) > 16 {
		name = name[:16]
	}
	for len(name) < 16 {
		name = append(name, ' ')
	}
	return put(append(dst, name...), uint32(t.Code), 2, c)
}

func ParseTypeName(b []byte, c DataCode) (TypeName, error) {
	if len(b) != 16+width(2, c) {
		return TypeName{}, derr(KindBody, 0, "type name response must be 16 characters plus the model code")
	}
	code, err := get(b, 16, 2, c)
	if err != nil {
		return TypeName{}, err
	}
	end := 16
	for end > 0 && b[end-1] == ' ' {
		end--
	}
	return TypeName{string(b[:end]), uint16(code)}, nil //nolint:gosec // G115: get(...,2,...) reads 2 bytes
}
