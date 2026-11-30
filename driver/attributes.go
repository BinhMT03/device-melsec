// SPDX-License-Identifier: Apache-2.0

// File attributes.go: resource attributes (docs/spec/04 §5.1, design §3.3).

package driver

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
)

// point is one resource's parsed addressing. Bit is -1 when the attribute is absent; Length is 0 when absent.
type point struct {
	Ref       client.Ref
	Device    client.Device
	ValueType string
	Bit       int
	Length    int
	ReadWrite string // "R", "W" or "RW"; an empty profile value counts as RW
}

// parseAttributes reads `device`, `address`, `bit`, `length` (spec/04 §5.1); values may be strings or numbers.
func parseAttributes(f client.Frame, attrs map[string]any, valueType, readWrite string) (point, error) {
	p := point{ValueType: valueType, Bit: -1, ReadWrite: readWrite}
	if p.ReadWrite == "" {
		p.ReadWrite = "RW"
	}
	sym, err := attrString(attrs, "device")
	if err != nil {
		return p, err
	}
	addr, err := attrString(attrs, "address")
	if err != nil {
		return p, err
	}
	var ok bool
	if p.Device, ok = client.LookupDevice(f, sym); !ok {
		return p, fmt.Errorf("unknown device %q", sym)
	}
	if p.Ref, err = client.ParseRef(f, sym, addr); err != nil {
		return p, err
	}
	if _, has := attrs["bit"]; has {
		if p.Bit, err = attrInt(attrs, "bit"); err != nil {
			return p, err
		}
		if p.Bit < 0 || p.Bit > 15 { // -1 is the "absent" marker, so reject it here
			return p, fmt.Errorf("attribute bit %d is outside 0-15", p.Bit)
		}
	}
	if _, has := attrs["length"]; has {
		if p.Length, err = attrInt(attrs, "length"); err != nil {
			return p, err
		}
	}
	return p, nil
}

func attrString(attrs map[string]any, key string) (string, error) {
	switch v := attrs[key].(type) {
	case nil:
		return "", fmt.Errorf("attribute %q is required", key)
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return s, nil
		}
		return "", fmt.Errorf("attribute %q is empty", key)
	case json.Number, int, int64, float64: // an address given as a bare number, e.g. address: 100
		n, err := attrInt(attrs, key)
		return strconv.Itoa(n), err
	}
	return "", fmt.Errorf("attribute %q: want a string or number, got %T", key, attrs[key])
}

// attrInt accepts integers, integral floats (YAML/JSON decoding) and decimal strings.
func attrInt(attrs map[string]any, key string) (int, error) {
	bad := fmt.Errorf("attribute %q: %v is not an integer", key, attrs[key])
	switch v := attrs[key].(type) {
	case int:
		return v, nil
	case int64:
		return int(v), nil
	case float64:
		if v != math.Trunc(v) || math.Abs(v) > math.MaxInt32 {
			return 0, bad
		}
		return int(v), nil
	case json.Number:
		n, err := strconv.Atoi(v.String())
		if err != nil {
			return 0, bad
		}
		return n, nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, bad
		}
		return n, nil
	}
	return 0, bad
}
