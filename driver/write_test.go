// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEncodeWords: encoding per value type (spec/04 §5.1); low word first for 32-bit values.
func TestEncodeWords(t *testing.T) {
	tests := []struct {
		name string
		vt   string
		v    any
		n    int
		want []uint16
	}{
		{"Int16 -1", "Int16", int16(-1), 1, []uint16{0xFFFF}},
		{"Int16 min", "Int16", int16(-32768), 1, []uint16{0x8000}},
		{"Uint16", "Uint16", uint16(0x8001), 1, []uint16{0x8001}},
		{"Int16Array", "Int16Array", []int16{1, -1, 32767}, 3, []uint16{1, 0xFFFF, 0x7FFF}},
		{"Uint16Array", "Uint16Array", []uint16{7, 8}, 2, []uint16{7, 8}},
		{"Int32 -2", "Int32", int32(-2), 2, []uint16{0xFFFE, 0xFFFF}},
		{"Uint32 low word first", "Uint32", uint32(0x12345678), 2, []uint16{0x5678, 0x1234}},
		{"Int32Array", "Int32Array", []int32{1, -1}, 4, []uint16{1, 0, 0xFFFF, 0xFFFF}},
		{"Uint32Array", "Uint32Array", []uint32{1, 65536}, 4, []uint16{1, 0, 0, 1}},
		{"Float32 0.75", "Float32", float32(0.75), 2, []uint16{0x0000, 0x3F40}},
		{"Float32Array", "Float32Array", []float32{0.75, -0.75}, 4, []uint16{0, 0x3F40, 0, 0xBF40}},
		{"String exact", "String", "ABCD", 2, []uint16{0x4241, 0x4443}},
		{"String short, NUL padded", "String", "AB", 3, []uint16{0x4241, 0, 0}},
		{"String odd", "String", "ABC", 2, []uint16{0x4241, 0x0043}},
		{"String empty", "String", "", 2, []uint16{0, 0}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := encodeWords(tc.vt, tc.v, tc.n)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.v, decodeWords(tc.vt, got, -1), "round trip")
		})
	}
}

func TestEncodeWordsRejects(t *testing.T) {
	tests := []struct {
		name string
		vt   string
		v    any
		n    int
	}{
		{"String too long", "String", "ABCDE", 2},
		{"Int16Array too short", "Int16Array", []int16{1, 2}, 3},
		{"Int16Array too long", "Int16Array", []int16{1, 2, 3}, 2},
		{"Float32Array mismatch", "Float32Array", []float32{1}, 4},
		{"wrong Go type", "Int16", "x", 1},
		{"string for non-String", "Int16", "x", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := encodeWords(tc.vt, tc.v, tc.n)
			assert.Error(t, err)
		})
	}
}

func TestEncodeBits(t *testing.T) {
	b, err := encodeBits("Bool", true, 1)
	require.NoError(t, err)
	assert.Equal(t, []bool{true}, b)
	b, err = encodeBits("BoolArray", []bool{true, false}, 2)
	require.NoError(t, err)
	assert.Equal(t, []bool{true, false}, b)
	_, err = encodeBits("BoolArray", []bool{true}, 2)
	assert.Error(t, err)
	_, err = encodeBits("Bool", int16(1), 1)
	assert.Error(t, err)
}
