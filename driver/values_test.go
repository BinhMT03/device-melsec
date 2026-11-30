// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestValuesWords: word decoding per value type (spec/04 §5.1); low word first for 32-bit values.
func TestValuesWords(t *testing.T) {
	w := func(v ...uint16) []uint16 { return v }
	tests := []struct {
		name string
		vt   string
		w    []uint16
		bit  int
		want any
	}{
		{"Int16 FFFF", "Int16", w(0xFFFF), -1, int16(-1)},
		{"Int16 max", "Int16", w(0x7FFF), -1, int16(32767)},
		{"Int16 min", "Int16", w(0x8000), -1, int16(-32768)},
		{"Uint16", "Uint16", w(0xFFFF), -1, uint16(65535)},
		{"Int16Array", "Int16Array", w(1, 0xFFFF, 0x8000), -1, []int16{1, -1, -32768}},
		{"Uint16Array", "Uint16Array", w(1, 0xFFFF), -1, []uint16{1, 65535}},
		{"Uint32 low word first", "Uint32", w(0x5678, 0x1234), -1, uint32(0x12345678)},
		{"Int32 -2", "Int32", w(0xFFFE, 0xFFFF), -1, int32(-2)},
		{"Int32 min", "Int32", w(0, 0x8000), -1, int32(-2147483648)},
		{"Int32 max", "Int32", w(0xFFFF, 0x7FFF), -1, int32(2147483647)},
		{"Int32Array", "Int32Array", w(1, 0, 0xFFFF, 0xFFFF), -1, []int32{1, -1}},
		{"Uint32Array", "Uint32Array", w(1, 0, 0, 1), -1, []uint32{1, 65536}},
		{"Float32 0.75", "Float32", w(0x0000, 0x3F40), -1, float32(0.75)},
		{"Float32Array", "Float32Array", w(0, 0x3F40, 0, 0xBF40), -1, []float32{0.75, -0.75}},
		{"String even, NUL padded", "String", w(0x4241, 0x0000), -1, "AB"},
		{"String odd length", "String", w(0x4241, 0x0043), -1, "ABC"},
		{"String no NUL", "String", w(0x4241, 0x4443), -1, "ABCD"},
		{"String all NUL", "String", w(0, 0), -1, ""},
		{"Bool bit 0", "Bool", w(0x0001), 0, true},
		{"Bool bit 0 clear", "Bool", w(0xFFFE), 0, false},
		{"Bool bit 15", "Bool", w(0x8000), 15, true},
		{"Bool bit 15 clear", "Bool", w(0x7FFF), 15, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, decodeWords(tc.vt, tc.w, tc.bit))
		})
	}
	// 0x3F40 in the low word is not 0.75: the word order matters
	assert.NotEqual(t, float32(0.75), decodeWords("Float32", w(0x3F40, 0), -1))
}

func TestValuesBitsAndDWord(t *testing.T) {
	assert.Equal(t, true, decodeBits("Bool", []bool{true}))
	assert.Equal(t, []bool{true, false}, decodeBits("BoolArray", []bool{true, false}))
	assert.Equal(t, uint32(0xFFFFFFFF), decodeDWord("Uint32", 0xFFFFFFFF))
	assert.Equal(t, int32(-1), decodeDWord("Int32", 0xFFFFFFFF))
	assert.Equal(t, int32(5), decodeDWord("Int32", 5))
}
