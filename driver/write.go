// SPDX-License-Identifier: Apache-2.0

// File write.go: HandleWriteCommands (docs/design/driver.md §3.5) and the value encoding, the inverse of values.go.

package driver

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
	sdkModels "github.com/edgexfoundry/device-sdk-go/v4/pkg/models"
)

// write implements HandleWriteCommands (design §3.5): one client call per parameter, in order, no merging. An error
// names the parameters already written.
func (d *Driver) write(name string, protocols map[string]models.ProtocolProperties, reqs []sdkModels.CommandRequest, params []*sdkModels.CommandValue) error {
	e, err := d.lookup(name, protocols)
	if err != nil {
		return err
	}
	if e.invalid != nil { // D-6
		return e.invalid
	}
	if len(reqs) != len(params) {
		return fmt.Errorf("melsec: %d requests but %d parameters", len(reqs), len(params))
	}
	var done []string
	for i, req := range reqs {
		if err := writeOne(e, req, params[i]); err != nil {
			msg := fmt.Sprintf("melsec: resource %s: %s", req.DeviceResourceName, strings.TrimPrefix(err.Error(), "melsec: "))
			if len(done) > 0 {
				msg += " (already written: " + strings.Join(done, ", ") + ")"
			}
			return errors.New(msg)
		}
		done = append(done, req.DeviceResourceName)
	}
	return nil
}

// writeOne validates the request with readWrite W (S read only, FX3 8000+, bit-in-word, point limits), encodes the
// value and makes one client call.
func writeOne(e *entry, req sdkModels.CommandRequest, cv *sdkModels.CommandValue) error {
	r := models.DeviceResource{Name: req.DeviceResourceName, Attributes: req.Attributes,
		Properties: models.ResourceProperties{ValueType: req.Type, ReadWrite: "W"}}
	p, n, err := validateResource(e.cfg.Client, r)
	if err != nil {
		return err
	}
	switch {
	case p.Device.Kind == client.DWord: // Int32/Uint32 on LTN/LSTN/LCN/LZ: one point (1402)
		w, err := encodeWords(req.Type, cv.Value, 2)
		if err != nil {
			return err
		}
		return e.cli.WriteDWord(p.Ref, uint32(w[0])|uint32(w[1])<<16)
	case strings.HasPrefix(req.Type, "Bool"): // Bool+bit is rejected by validateResource (read only)
		b, err := encodeBits(req.Type, cv.Value, n)
		if err != nil {
			return err
		}
		return e.cli.WriteBits(p.Ref, b)
	}
	w, err := encodeWords(req.Type, cv.Value, n)
	if err != nil {
		return err
	}
	return e.cli.WriteWords(p.Ref, w)
}

// encodeBits turns a Bool or BoolArray value into n bits.
func encodeBits(vt string, v any, n int) ([]bool, error) {
	switch x := v.(type) {
	case bool:
		return []bool{x}, nil
	case []bool:
		if len(x) != n {
			return nil, fmt.Errorf("array has %d elements, want length %d", len(x), n)
		}
		return x, nil
	}
	return nil, fmt.Errorf("value of type %T is not %s", v, vt)
}

// encodeWords turns a value of value type vt into n words, the inverse of decodeWords: low word first for 32-bit
// values (spec/04 §5.1), String two characters per word, low byte first, NUL padded to n words.
func encodeWords(vt string, v any, n int) ([]uint16, error) {
	var w []uint16
	switch x := v.(type) {
	case uint16:
		w = []uint16{x}
	case []uint16:
		w = x
	case int16:
		w = []uint16{uint16(x)} //nolint:gosec // G115: two's complement reinterpretation is intended
	case []int16:
		for _, e := range x {
			w = append(w, uint16(e)) //nolint:gosec // G115: two's complement reinterpretation is intended
		}
	case uint32:
		w = split32(x)
	case []uint32:
		for _, e := range x {
			w = append(w, split32(e)...)
		}
	case int32:
		w = split32(uint32(x)) //nolint:gosec // G115: two's complement reinterpretation is intended
	case []int32:
		for _, e := range x {
			w = append(w, split32(uint32(e))...) //nolint:gosec // G115: two's complement reinterpretation is intended
		}
	case float32:
		w = split32(math.Float32bits(x))
	case []float32:
		for _, e := range x {
			w = append(w, split32(math.Float32bits(e))...)
		}
	case string:
		if vt != "String" || len(x) > 2*n {
			return nil, fmt.Errorf("string of %d bytes does not fit %d words", len(x), n)
		}
		b := append([]byte(x), make([]byte, 2*n-len(x))...)
		for i := 0; i < len(b); i += 2 {
			w = append(w, binary.LittleEndian.Uint16(b[i:]))
		}
	default:
		return nil, fmt.Errorf("value of type %T is not %s", v, vt)
	}
	if len(w) != n {
		return nil, fmt.Errorf("value has %d words, want %d (array length)", len(w), n)
	}
	return w, nil
}

// split32 returns the low word first.
func split32(v uint32) []uint16 { return []uint16{uint16(v), uint16(v >> 16)} } //nolint:gosec // G115: truncation to the low word is intended
