// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/slmp"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
)

var (
	cfgIQR   = client.Config{Frame: client.F3E, Family: client.IQR, Style: slmp.StyleIQR}
	cfgIQRQL = client.Config{Frame: client.F3E, Family: client.IQR, Style: slmp.StyleQL}
	cfgQ     = client.Config{Frame: client.F4E, Family: client.Q}
	cfgQASC  = client.Config{Frame: client.F3E, Family: client.Q, Code: slmp.ASCII}
	cfgFX5   = client.Config{Frame: client.F3E, Family: client.FX5}
	cfgFX3   = client.Config{Frame: client.F1E, Family: client.FX3}
)

func res(vt, rw string, attrs map[string]any) models.DeviceResource {
	return models.DeviceResource{Name: "r", Properties: models.ResourceProperties{ValueType: vt, ReadWrite: rw}, Attributes: attrs}
}

func at(dev, addr string, extra ...any) map[string]any {
	m := map[string]any{"device": dev, "address": addr}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i].(string)] = extra[i+1]
	}
	return m
}

type vcase struct {
	name string
	cfg  client.Config
	vt   string
	rw   string
	a    map[string]any
	err  string // substring of the error, "" = accepted
}

func runCases(t *testing.T, cases []vcase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateProfile(c.cfg, models.DeviceProfile{DeviceResources: []models.DeviceResource{res(c.vt, c.rw, c.a)}})
			if c.err == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "melsec: resource r: ")
			assert.Contains(t, err.Error(), c.err)
		})
	}
}

// TestValidateAttributes: unknown device, address base, bit rules (spec/04 §5.3).
func TestValidateAttributes(t *testing.T) {
	runCases(t, []vcase{
		{"ok D Int16", cfgQ, "Int16", "RW", at("D", "100"), ""},
		{"ok X hex on Q", cfgQ, "Bool", "R", at("X", "1F0"), ""},
		{"unknown device", cfgQ, "Int16", "R", at("QQ", "1"), "unknown device"},
		{"device missing", cfgQ, "Int16", "R", map[string]any{"address": "1"}, `"device" is required`},
		{"bad decimal address", cfgQ, "Int16", "R", at("D", "1F"), "not a valid base-10"},
		{"bad hex address", cfgQ, "Bool", "R", at("X", "1G"), "not a valid base-16"},
		{"ZR decimal address, hex digit rejected (D-10)", cfgQ, "Int16", "R", at("ZR", "1F"), "not a valid base-10"},
		{"bit ok", cfgQ, "Bool", "R", at("D", "300", "bit", 3), ""},
		{"bit 15 ok", cfgQ, "Bool", "R", at("D", "300", "bit", 15), ""},
		{"bit 16", cfgQ, "Bool", "R", at("D", "300", "bit", 16), "outside 0-15"},
		{"bit negative", cfgQ, "Bool", "R", at("D", "300", "bit", -1), "outside 0-15"},
		{"bit on bit device", cfgQ, "Bool", "R", at("M", "100", "bit", 1), "bit needs value type Bool on a word device"},
		{"bit with Int16", cfgQ, "Int16", "R", at("D", "300", "bit", 1), "bit needs value type Bool"},
		{"bit with BoolArray", cfgQ, "BoolArray", "R", at("D", "300", "bit", 1, "length", 2), "bit needs value type Bool"},
		{"bit on dword device", cfgIQR, "Bool", "R", at("LCN", "1", "bit", 1), "bit needs value type Bool on a word device"},
		{"Bool on word device without bit", cfgQ, "Bool", "R", at("D", "300"), "needs attribute bit"},
		{"Bool+bit with W", cfgQ, "Bool", "W", at("D", "300", "bit", 1), "readWrite R"},
		{"Bool+bit with RW", cfgQ, "Bool", "RW", at("D", "300", "bit", 1), "readWrite R"},
	})
}

// TestValidateValueTypes: spec/04 §5.1 value type mapping and point counts.
func TestValidateValueTypes(t *testing.T) {
	runCases(t, []vcase{
		{"Bool on bit device", cfgQ, "Bool", "RW", at("M", "100"), ""},
		{"BoolArray with length", cfgQ, "BoolArray", "RW", at("M", "100", "length", 8), ""},
		{"BoolArray without length", cfgQ, "BoolArray", "R", at("M", "100"), "needs attribute length"},
		{"BoolArray on word device", cfgQ, "BoolArray", "R", at("D", "100", "length", 2), "needs attribute bit"},
		{"Int16 on word device", cfgQ, "Int16", "RW", at("D", "100"), ""},
		{"Uint16Array", cfgQ, "Uint16Array", "R", at("D", "100", "length", 4), ""},
		{"Int16Array without length", cfgQ, "Int16Array", "R", at("D", "100"), "needs attribute length"},
		{"Int16 on bit device aligned", cfgQ, "Int16", "R", at("X", "10"), ""},
		{"Int16 on bit device not aligned (WI-03)", cfgQ, "Int16", "R", at("M", "3"), "multiple of 16"},
		{"Int16Array on bit device not aligned", cfgQ, "Int16Array", "R", at("M", "8", "length", 2), "multiple of 16"},
		{"Int32 on bit device", cfgQ, "Int32", "R", at("M", "16"), "not allowed on device M"},
		{"Int32 on word device", cfgQ, "Int32", "RW", at("D", "100"), ""},
		{"Float32Array on word device", cfgQ, "Float32Array", "R", at("D", "100", "length", 3), ""},
		{"Int32 on dword device", cfgIQR, "Int32", "RW", at("LCN", "1"), ""},
		{"Uint32 on LTN", cfgIQR, "Uint32", "R", at("LTN", "1"), ""},
		{"Int32 on LZ", cfgIQR, "Int32", "RW", at("LZ", "0"), ""},
		{"Float32 on dword device", cfgIQR, "Float32", "R", at("LCN", "1"), "not allowed on device LCN"},
		{"Int32Array on dword device", cfgIQR, "Int32Array", "R", at("LCN", "1", "length", 2), "not allowed on device LCN"},
		{"Int16 on dword device", cfgIQR, "Int16", "R", at("LCN", "1"), "not allowed on device LCN"},
		{"Bool on dword device", cfgIQR, "Bool", "R", at("LCN", "1"), "not allowed on device LCN"},
		{"String", cfgQ, "String", "RW", at("D", "500", "length", 10), ""},
		{"String without length", cfgQ, "String", "RW", at("D", "500"), "needs attribute length"},
		{"String length 0", cfgQ, "String", "RW", at("D", "500", "length", 0), "needs attribute length"},
		{"String on bit device", cfgQ, "String", "RW", at("M", "0", "length", 2), "not allowed on device M"},
		{"Int64", cfgQ, "Int64", "R", at("D", "0"), "OQ-22"},
		{"Uint64Array", cfgQ, "Uint64Array", "R", at("D", "0", "length", 2), "OQ-22"},
		{"Float64", cfgQ, "Float64", "R", at("D", "0"), "OQ-22"},
		{"Int8 unsupported", cfgQ, "Int8", "R", at("D", "0"), "not allowed on device D"},
		{"Binary unsupported", cfgQ, "Binary", "R", at("D", "0"), "not allowed on device D"},
	})
}

// TestValidateFamily: spec/04 §4 availability, §5.3 family rules.
func TestValidateFamily(t *testing.T) {
	runCases(t, []vcase{
		{"V on Q", cfgQ, "Bool", "R", at("V", "0"), ""},
		{"V on FX5", cfgFX5, "Bool", "R", at("V", "0"), "not available"},
		{"DX on iQ-R", cfgIQR, "Bool", "R", at("DX", "0"), ""},
		{"DX on FX5", cfgFX5, "Bool", "R", at("DX", "0"), "not available"},
		{"ZR on Q", cfgQ, "Int16", "R", at("ZR", "100"), ""},
		{"ZR on FX5", cfgFX5, "Int16", "R", at("ZR", "100"), "not available"},
		{"RD on iQ-R", cfgIQR, "Int16", "R", at("RD", "0"), ""},
		{"RD on Q", cfgQ, "Int16", "R", at("RD", "0"), "not available"},
		{"LTN on Q", cfgQ, "Int32", "R", at("LTN", "0"), "not available"},
		{"LTN on iQ-R", cfgIQR, "Int32", "R", at("LTN", "0"), ""},
		{"LSTN on iQ-R with ql style", cfgIQRQL, "Int32", "R", at("LSTN", "0"), "needs Subcommand iqr"},
		{"LCN on iQ-R with ql style", cfgIQRQL, "Int32", "R", at("LCN", "0"), "needs Subcommand iqr"},
		{"LTS", cfgIQR, "Bool", "R", at("LTS", "0"), "not supported in v1"},
		{"LTC", cfgIQR, "Bool", "R", at("LTC", "0"), "not supported in v1"},
		{"LSTS", cfgIQR, "Bool", "R", at("LSTS", "0"), "not supported in v1"},
		{"LSTC", cfgIQR, "Bool", "R", at("LSTC", "0"), "not supported in v1"},
		{"LCS on iQ-R", cfgIQR, "Bool", "R", at("LCS", "0"), ""},
		{"LCS on iQ-F", cfgFX5, "Bool", "R", at("LCS", "0"), "OQ-15"},
		{"LCC on iQ-F", cfgFX5, "Bool", "R", at("LCC", "0"), "OQ-15"},
		{"LCN on iQ-F", cfgFX5, "Int32", "R", at("LCN", "0"), "OQ-15"},
		{"LZ on iQ-F", cfgFX5, "Int32", "R", at("LZ", "0"), "OQ-15"},
		{"X on iQ-F", cfgFX5, "Bool", "R", at("X", "20"), "OQ-11"},
		{"Y on iQ-F", cfgFX5, "Bool", "R", at("Y", "0"), "OQ-11"},
		{"M on iQ-F", cfgFX5, "Bool", "RW", at("M", "0"), ""},
		{"SS alias on Q", cfgQ, "Bool", "R", at("SS", "0"), ""},
		{"ZR with ascii", cfgQASC, "Int16", "R", at("ZR", "100"), "OQ-41"},
		{"D with ascii", cfgQASC, "Int16", "R", at("D", "100"), ""},
		{"write to S", cfgQ, "Bool", "W", at("S", "0"), "read only"},
		{"write RW to S", cfgQ, "Bool", "RW", at("S", "0"), "read only"},
		{"read S", cfgQ, "Bool", "R", at("S", "0"), ""},
		{"write dword device LZ (1402)", cfgIQR, "Uint32", "W", at("LZ", "1"), ""},
	})
}

// TestValidateLimits: per-request point limits through client.Check (spec/03 §4).
func TestValidateLimits(t *testing.T) {
	runCases(t, []vcase{
		{"String within limit", cfgQ, "String", "R", at("D", "0", "length", 960), ""},
		{"String over word limit", cfgQ, "String", "R", at("D", "0", "length", 5000), "outside 1.."},
		{"BoolArray over bit limit", cfgQ, "BoolArray", "R", at("M", "0", "length", 100000), "outside 1.."},
		{"Int32Array words = 2n over limit", cfgQ, "Int32Array", "R", at("D", "0", "length", 960), "outside 1.."},
		{"write limit", cfgQ, "Uint16Array", "W", at("D", "0", "length", 5000), "outside 1.."},
	})
}

// TestValidateFX3: spec/04 §7 (FX3, 1E frame).
func TestValidateFX3(t *testing.T) {
	runCases(t, []vcase{
		{"X17 accepted", cfgFX3, "Bool", "R", at("X", "17"), ""},
		{"X377 accepted", cfgFX3, "Bool", "R", at("X", "377"), ""},
		{"X18 rejected", cfgFX3, "Bool", "R", at("X", "18"), "not a valid base-8"},
		{"X400 outside range", cfgFX3, "Bool", "R", at("X", "400"), "head-outside-range"},
		{"Y20 as Uint16 aligned", cfgFX3, "Uint16", "R", at("Y", "20"), ""},
		{"X10 as Uint16 not aligned", cfgFX3, "Uint16", "R", at("X", "10"), "word-head-not-multiple-of-16"},
		{"M3 as Uint16 not aligned", cfgFX3, "Uint16", "R", at("M", "3"), "word-head-not-multiple-of-16"},
		{"TC not in FX3 table", cfgFX3, "Bool", "R", at("TC", "0"), "unknown device"},
		{"ZR not in FX3 table", cfgFX3, "Int16", "R", at("ZR", "0"), "unknown device"},
		{"D7999 Int16", cfgFX3, "Int16", "R", at("D", "7999"), ""},
		{"D7999 Int32 spans D8000", cfgFX3, "Int32", "R", at("D", "7999"), "span-leaves-segment"},
		{"D7998 Int32", cfgFX3, "Int32", "R", at("D", "7998"), ""},
		{"D7990 String 20 spans", cfgFX3, "String", "R", at("D", "7990", "length", 20), "span-leaves-segment"},
		{"CN199 Int32 two words of CN199 CN200", cfgFX3, "Int32", "R", at("CN", "199"), "span-leaves-segment"},
		{"BoolArray M7679-M7680 spans", cfgFX3, "BoolArray", "R", at("M", "7679", "length", 2), "span-leaves-segment"},
		{"CN200 Int32", cfgFX3, "Int32", "RW", at("CN", "200"), ""},
		{"CN200 Uint32Array", cfgFX3, "Uint32Array", "R", at("CN", "200", "length", 4), ""},
		{"CN200 Int16", cfgFX3, "Int16", "R", at("CN", "200"), "CN200 and above"},
		{"CN200 Float32", cfgFX3, "Float32", "R", at("CN", "200"), "CN200 and above"},
		{"CN255 Int32", cfgFX3, "Int32", "R", at("CN", "255"), ""},
		{"CN256 out of range", cfgFX3, "Int32", "R", at("CN", "256"), "head-outside-range"},
		{"CN10 Int16", cfgFX3, "Int16", "RW", at("CN", "10"), ""},
		{"D8000 read only", cfgFX3, "Uint16", "R", at("D", "8000"), ""},
		{"D8000 RW", cfgFX3, "Uint16", "RW", at("D", "8000"), "readWrite must be R"},
		{"D8511 W", cfgFX3, "Uint16", "W", at("D", "8511"), "readWrite must be R"},
		{"M8000 RW", cfgFX3, "Bool", "RW", at("M", "8000"), "readWrite must be R"},
		{"M8000 R", cfgFX3, "Bool", "R", at("M", "8000"), ""},
		{"M0 RW", cfgFX3, "Bool", "RW", at("M", "0"), ""},
		{"S write on FX3 allowed", cfgFX3, "Bool", "RW", at("S", "0"), ""},
		{"BoolArray over 256 bit limit", cfgFX3, "BoolArray", "R", at("M", "0", "length", 300), "points-over-limit"},
		{"Uint16Array over 64 word limit", cfgFX3, "Uint16Array", "R", at("D", "0", "length", 65), "points-over-limit"},
		{"Int16 word on bit device with Bool+bit", cfgFX3, "Bool", "R", at("D", "100", "bit", 2), ""},
		{"Int64", cfgFX3, "Int64", "R", at("D", "0"), "OQ-22"},
	})
}

// TestValidateFX5: an iQ-F profile using X is rejected whole (WI-19).
func TestValidateFX5Profile(t *testing.T) {
	p := models.DeviceProfile{DeviceResources: []models.DeviceResource{
		{Name: "ok", Properties: models.ResourceProperties{ValueType: "Bool", ReadWrite: "R"}, Attributes: at("M", "0")},
		{Name: "inputs", Properties: models.ResourceProperties{ValueType: "Uint16", ReadWrite: "R"}, Attributes: at("X", "0")},
	}}
	err := validateProfile(cfgFX5, p)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "melsec: resource inputs: ")
	assert.NotContains(t, err.Error(), "resource ok")
}

// TestValidateJoin: every failing resource is reported.
func TestValidateJoin(t *testing.T) {
	bad := func(n string) models.DeviceResource {
		r := res("Int64", "R", at("D", "0"))
		r.Name = n
		return r
	}
	err := validateProfile(cfgQ, models.DeviceProfile{DeviceResources: []models.DeviceResource{bad("a"), res("Int16", "R", at("D", "0")), bad("b")}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "melsec: resource a: ")
	assert.Contains(t, err.Error(), "melsec: resource b: ")
	assert.NoError(t, validateProfile(cfgQ, models.DeviceProfile{}))
}
