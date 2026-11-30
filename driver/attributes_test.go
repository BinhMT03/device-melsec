// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
)

// TestAttributes: spec/04 §5.1, values as strings or numbers.
func TestAttributes(t *testing.T) {
	d, _ := client.LookupDevice(client.F3E, "D")
	p, err := parseAttributes(client.F3E, map[string]any{"device": "D", "address": "200", "length": 10}, "String", "")
	require.NoError(t, err)
	assert.Equal(t, point{Ref: client.Ref{Sym: "D", No: 200}, Device: d, ValueType: "String", Bit: -1, Length: 10, ReadWrite: "RW"}, p)

	for name, tc := range map[string]struct {
		attrs map[string]any
		f     client.Frame
		bit   int
		leng  int
		no    uint32
	}{
		"numeric address, bit and length":   {map[string]any{"device": "D", "address": 300, "bit": 3, "length": 2}, client.F3E, 3, 2, 300},
		"float64 (YAML/JSON decoded)":       {map[string]any{"device": "D", "address": float64(300), "bit": float64(3), "length": float64(2)}, client.F3E, 3, 2, 300},
		"string numbers":                    {map[string]any{"device": "D", "address": "300", "bit": "3", "length": " 2 "}, client.F3E, 3, 2, 300},
		"json.Number":                       {map[string]any{"device": "D", "address": json.Number("300"), "bit": json.Number("3"), "length": json.Number("2")}, client.F3E, 3, 2, 300},
		"int64":                             {map[string]any{"device": "D", "address": int64(300), "bit": int64(3), "length": int64(2)}, client.F3E, 3, 2, 300},
		"hex address on 3E":                 {map[string]any{"device": "W", "address": "1F0"}, client.F3E, -1, 0, 0x1F0},
		"octal X on 1E":                     {map[string]any{"device": "X", "address": "17"}, client.F1E, -1, 0, 15},
		"ZR address is decimal (D-10)":      {map[string]any{"device": "ZR", "address": "100"}, client.F3E, -1, 0, 100},
		"alias SN is canonical STN":         {map[string]any{"device": "SN", "address": "1"}, client.F3E, -1, 0, 1},
		"whitespace around device/address":  {map[string]any{"device": " D ", "address": " 7 "}, client.F3E, -1, 0, 7},
		"length absent stays 0, bit absent": {map[string]any{"device": "M", "address": "0"}, client.F3E, -1, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := parseAttributes(tc.f, tc.attrs, "Int16", "R")
			require.NoError(t, err)
			assert.Equal(t, tc.bit, p.Bit)
			assert.Equal(t, tc.leng, p.Length)
			assert.Equal(t, tc.no, p.Ref.No)
		})
	}
	p, err = parseAttributes(client.F3E, map[string]any{"device": "SN", "address": "1"}, "Int16", "R")
	require.NoError(t, err)
	assert.Equal(t, "STN", p.Ref.Sym)
}

func TestAttributesErrors(t *testing.T) {
	for name, attrs := range map[string]map[string]any{
		"nil map":             nil,
		"device missing":      {"address": "1"},
		"address missing":     {"device": "D"},
		"device empty":        {"device": " ", "address": "1"},
		"device wrong type":   {"device": true, "address": "1"},
		"unknown device":      {"device": "QQ", "address": "1"},
		"bad address digits":  {"device": "D", "address": "1F"},
		"bit not integer":     {"device": "D", "address": "1", "bit": 1.5},
		"bit text":            {"device": "D", "address": "1", "bit": "x"},
		"bit wrong type":      {"device": "D", "address": "1", "bit": true},
		"length not integer":  {"device": "D", "address": "1", "length": "2.5"},
		"length json garbage": {"device": "D", "address": "1", "length": json.Number("a")},
		"address float":       {"device": "D", "address": 1.5},
		"address huge":        {"device": "D", "address": 1e300},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseAttributes(client.F3E, attrs, "Int16", "R")
			assert.Error(t, err)
		})
	}
}
