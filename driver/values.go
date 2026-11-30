// SPDX-License-Identifier: Apache-2.0

// File values.go: PLC data to EdgeX values (docs/design/driver.md §3.4, spec/04 §5.1).

package driver

import (
	"encoding/binary"
	"math"
	"strings"
)

// i16 reinterprets a word as two's complement.
func i16(w uint16) int16 {
	if w > math.MaxInt16 {
		return int16(int32(w) - 1<<16) //nolint:gosec // G115: w-65536 is in -32768..-1 here
	}
	return int16(w) //nolint:gosec // G115: w <= MaxInt16 checked above
}

// i32 reinterprets a double word as two's complement.
func i32(v uint32) int32 {
	if v > math.MaxInt32 {
		return int32(int64(v) - 1<<32) //nolint:gosec // G115: v-2^32 is in -2^31..-1 here
	}
	return int32(v) //nolint:gosec // G115: v <= MaxInt32 checked above
}

// pairs joins words two by two, low word first: the lower device number holds the low word (spec/04 §5.1).
func pairs(w []uint16) []uint32 {
	out := make([]uint32, len(w)/2)
	for i := range out {
		out[i] = uint32(w[2*i]) | uint32(w[2*i+1])<<16
	}
	return out
}

// decodeBits turns the bits read from a bit device into the Go value of value type vt (Bool or BoolArray).
func decodeBits(vt string, b []bool) any {
	if vt == "BoolArray" {
		return b
	}
	return b[0]
}

// decodeWords turns words read from a word device into the Go value of value type vt. bit >= 0 selects one bit of
// the first word (Bool on a word device). The caller has read the number of words that validateResource returned.
func decodeWords(vt string, w []uint16, bit int) any {
	switch vt {
	case "Bool":
		return w[0]>>uint(bit)&1 == 1 //nolint:gosec // G115: bit is 0-15, checked by parseAttributes
	case "Uint16":
		return w[0]
	case "Uint16Array":
		return w
	case "Int16":
		return i16(w[0])
	case "Int16Array":
		out := make([]int16, len(w))
		for i, x := range w {
			out[i] = i16(x)
		}
		return out
	case "String": // two characters per word, low byte first (spec/04 §5.1); trailing NULs are padding
		b := make([]byte, 0, 2*len(w))
		for _, x := range w {
			b = binary.LittleEndian.AppendUint16(b, x)
		}
		return strings.TrimRight(string(b), "\x00")
	}
	d := pairs(w)
	switch vt {
	case "Uint32":
		return d[0]
	case "Uint32Array":
		return d
	case "Int32":
		return i32(d[0])
	case "Float32":
		return math.Float32frombits(d[0])
	}
	out32, outF := make([]int32, len(d)), make([]float32, len(d)) // Int32Array, Float32Array
	for i, x := range d {
		out32[i], outF[i] = i32(x), math.Float32frombits(x)
	}
	if vt == "Int32Array" {
		return out32
	}
	return outF
}

// decodeDWord turns the double word of a dword device (LTN, LSTN, LCN, LZ) into Uint32 or Int32.
func decodeDWord(vt string, v uint32) any {
	if vt == "Int32" {
		return i32(v)
	}
	return v
}
