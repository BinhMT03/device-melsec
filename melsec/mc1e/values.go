// SPDX-License-Identifier: Apache-2.0

package mc1e

import "encoding/binary"

// Value encoding [FX3-ADP §7.3.4 p.66-67].

// AppendBits packs 4 bits per point, first point in the upper nibble, odd count padded with a 0 nibble
// [FX3-ADP §7.3.4 p.66; §7.5.2 p.72].
func AppendBits(dst []byte, v []bool) []byte {
	for i, on := range v {
		var d byte
		if on {
			d = 1
		}
		if i%2 == 0 {
			dst = append(dst, d<<4)
		} else {
			dst[len(dst)-1] |= d
		}
	}
	return dst
}

// ParseBits is the inverse of AppendBits; len(b) must be ceil(n/2).
func ParseBits(b []byte, n int) ([]bool, error) {
	if n < 0 || len(b) != (n+1)/2 {
		return nil, &DecodeError{Kind: KindLength, Msg: "bit data length does not match the point count"}
	}
	out := make([]bool, n)
	for i := range out {
		nib := b[i/2]
		if i%2 == 0 {
			nib >>= 4
		}
		out[i] = nib&0x0F != 0
	}
	return out, nil
}

// AppendWords writes each word low byte first [FX3-ADP §7.3.4 p.67].
func AppendWords(dst []byte, v []uint16) []byte {
	for _, w := range v {
		dst = binary.LittleEndian.AppendUint16(dst, w)
	}
	return dst
}

// ParseWords is the inverse of AppendWords; len(b) must be 2n.
func ParseWords(b []byte, n int) ([]uint16, error) {
	if n < 0 || len(b) != 2*n {
		return nil, &DecodeError{Kind: KindLength, Msg: "word data length does not match the point count"}
	}
	out := make([]uint16, n)
	for i := range out {
		out[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return out, nil
}
