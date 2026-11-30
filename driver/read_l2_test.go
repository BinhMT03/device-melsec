// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"testing"
	"time"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/plcsim"
	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces/mocks"
	sdkModels "github.com/edgexfoundry/device-sdk-go/v4/pkg/models"
)

var presets = []string{"iqr", "q", "l", "fx5", "fx3"}

// readOneL2 reads one resource named "r" through HandleReadCommands.
func readOneL2(t *testing.T, d *Driver, p props, vt string, attrs map[string]any) (any, error) {
	t.Helper()
	cvs, err := d.HandleReadCommands("plc1", proto(p), []sdkModels.CommandRequest{{DeviceResourceName: "r", Type: vt, Attributes: attrs}})
	if err != nil {
		return nil, err
	}
	require.Len(t, cvs, 1)
	assert.Equal(t, "r", cvs[0].DeviceResourceName)
	assert.Equal(t, vt, cvs[0].Type)
	return cvs[0].Value, nil
}

type l2case struct {
	name  string
	vt    string
	attrs map[string]any
	load  func(*plcsim.Sim) error
	want  any
}

func words(sym string, no uint32, v ...uint16) func(*plcsim.Sim) error {
	return func(s *plcsim.Sim) error { return s.SetWords(sym, no, v...) }
}

func bits(sym string, no uint32, v ...bool) func(*plcsim.Sim) error {
	return func(s *plcsim.Sim) error { return s.SetBits(sym, no, v...) }
}

func runL2(t *testing.T, sim *plcsim.Sim, d *Driver, p props, cases []l2case) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, tc.load(sim))
			got, err := readOneL2(t, d, p, tc.vt, tc.attrs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// commonL2 runs on every preset: D and M exist everywhere, and 1E and 3E/4E agree on the value mapping.
var commonL2 = []l2case{
	{"Int16 FFFF", "Int16", at("D", "100"), words("D", 100, 0xFFFF), int16(-1)},
	{"Uint16", "Uint16", at("D", "101"), words("D", 101, 0x8001), uint16(0x8001)},
	{"Int32 -2", "Int32", at("D", "102"), words("D", 102, 0xFFFE, 0xFFFF), int32(-2)},
	{"Uint32 low word first", "Uint32", at("D", "104"), words("D", 104, 0x5678, 0x1234), uint32(0x12345678)},
	{"Float32 0.75", "Float32", at("D", "106"), words("D", 106, 0, 0x3F40), float32(0.75)},
	{"Int16Array", "Int16Array", at("D", "110", "length", 3), words("D", 110, 1, 0xFFFF, 0x7FFF), []int16{1, -1, 32767}},
	{"Uint16Array", "Uint16Array", at("D", "113", "length", 2), words("D", 113, 7, 8), []uint16{7, 8}},
	{"Int32Array", "Int32Array", at("D", "120", "length", 2), words("D", 120, 1, 0, 0xFFFF, 0xFFFF), []int32{1, -1}},
	{"Uint32Array", "Uint32Array", at("D", "124", "length", 2), words("D", 124, 1, 0, 0, 1), []uint32{1, 65536}},
	{"Float32Array", "Float32Array", at("D", "130", "length", 2), words("D", 130, 0, 0x3F40, 0, 0xBF40), []float32{0.75, -0.75}},
	{"String odd chars", "String", at("D", "140", "length", 3), words("D", 140, 0x4241, 0x4443, 0x0045), "ABCDE"},
	{"String NUL padded", "String", at("D", "143", "length", 3), words("D", 143, 0x4241, 0, 0), "AB"},
	{"Bool bit 15 of word", "Bool", at("D", "150", "bit", 15), words("D", 150, 0x8000), true},
	{"Bool bit 0 of word", "Bool", at("D", "151", "bit", 0), words("D", 151, 0xFFFE), false},
	{"Bool M", "Bool", at("M", "10"), bits("M", 10, true), true},
	{"BoolArray M", "BoolArray", at("M", "16", "length", 4), bits("M", 16, true, false, true, true), []bool{true, false, true, true}},
	{"Uint16 word access to M32", "Uint16", at("M", "32"), words("M", 32, 0xA5A5), uint16(0xA5A5)},
}

func TestL2ReadValues(t *testing.T) {
	for _, preset := range presets {
		t.Run(preset, func(t *testing.T) {
			sim, p := startSim(t, preset)
			d, _ := newTestDriver(t, assert.AnError)
			runL2(t, sim, d, p, commonL2)
		})
	}
}

// TestL2ReadFX3: octal X, CN200+ as 32-bit counters (two sim memory words each, index 200+2(n-200)), D7999 bounds.
func TestL2ReadFX3(t *testing.T) {
	sim, p := startSim(t, "fx3")
	d, _ := newTestDriver(t, assert.AnError)
	runL2(t, sim, d, p, []l2case{
		{"X17 is bit 15", "Bool", at("X", "17"), bits("X", 15, true), true},
		{"X20 Uint16 aligned", "Uint16", at("X", "20"), words("X", 16, 0x00FF), uint16(0xFF)},
		{"CN200 Int32", "Int32", at("CN", "200"), words("CN", 200, 0xFFFF, 0xFFFF), int32(-1)},
		{"CN201 Uint32", "Uint32", at("CN", "201"), words("CN", 202, 0x5678, 0x1234), uint32(0x12345678)},
		{"CN200 Uint32Array", "Uint32Array", at("CN", "200", "length", 2), words("CN", 200, 1, 0, 2, 0), []uint32{1, 2}},
		{"CN10 Int16", "Int16", at("CN", "10"), words("CN", 10, 0xFFFE), int16(-2)},
		{"D7999 Int16", "Int16", at("D", "7999"), words("D", 7999, 0x8000), int16(-32768)},
		{"D8000 special read", "Uint16", at("D", "8000"), words("D", 8000, 3), uint16(3)},
	})
	n := len(sim.Log())
	for _, bad := range []struct {
		vt    string
		attrs map[string]any
	}{
		{"Bool", at("X", "18")},
		{"Int32", at("D", "7999")},
		{"Int16", at("CN", "200")},
	} {
		_, err := readOneL2(t, d, p, bad.vt, bad.attrs)
		assert.ErrorContains(t, err, "melsec: resource r: ")
	}
	assert.Len(t, sim.Log(), n, "rejected before any send")
}

// TestL2ReadDWord: Int32/Uint32 on dword devices use the dword read (design §3.4).
func TestL2ReadDWord(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, sim.SetWords("LCN", 4, 0xFFFE, 0xFFFF))
	require.NoError(t, sim.SetWords("LZ", 1, 0x5678, 0x1234))
	require.NoError(t, sim.SetWords("LTN", 3, 0x0001, 0x0001, 0, 0))
	for _, tc := range []struct {
		vt   string
		attr map[string]any
		want any
	}{
		{"Int32", at("LCN", "4"), int32(-2)},
		{"Uint32", at("LCN", "4"), uint32(0xFFFFFFFE)},
		{"Uint32", at("LZ", "1"), uint32(0x12345678)},
		{"Uint32", at("LTN", "3"), uint32(0x10001)},
	} {
		got, err := readOneL2(t, d, p, tc.vt, tc.attr)
		require.NoError(t, err, "%s %v", tc.vt, tc.attr)
		assert.Equal(t, tc.want, got)
	}
	_, err := readOneL2(t, d, p, "Int16", at("LCN", "4"))
	assert.Error(t, err)
}

// TestL2ReadLimit: a resource of exactly the point limit passes, limit+1 is rejected before any send.
func TestL2ReadLimit(t *testing.T) {
	for _, preset := range presets {
		t.Run(preset, func(t *testing.T) {
			sim, p := startSim(t, preset)
			d, _ := newTestDriver(t, assert.AnError)
			cfg, err := parseProtocol(proto(p))
			require.NoError(t, err)
			wl := client.MaxPoints(cfg.Client, client.OpReadWords, client.Ref{Sym: "D", No: 0})
			bl := client.MaxPoints(cfg.Client, client.OpReadBits, client.Ref{Sym: "M", No: 0})
			require.Positive(t, wl)
			require.Positive(t, bl)

			got, err := readOneL2(t, d, p, "Uint16Array", at("D", "0", "length", wl))
			require.NoError(t, err)
			assert.Len(t, got, wl)
			got, err = readOneL2(t, d, p, "BoolArray", at("M", "0", "length", bl))
			require.NoError(t, err)
			assert.Len(t, got, bl)

			n := len(sim.Log())
			require.Positive(t, n)
			_, err = readOneL2(t, d, p, "Uint16Array", at("D", "0", "length", wl+1))
			require.ErrorContains(t, err, "melsec: resource r: ")
			_, err = readOneL2(t, d, p, "BoolArray", at("M", "0", "length", bl+1))
			require.ErrorContains(t, err, "melsec: resource r: ")
			_, err = readOneL2(t, d, p, "Int32Array", at("D", "0", "length", wl/2+1))
			require.ErrorContains(t, err, "melsec: resource r: ")
			assert.Len(t, sim.Log(), n, "limit+1 must be rejected before any send")
		})
	}
}

// D-6: a device registered with an invalid profile fails every command with the stored reason, nothing is sent.
func TestL2ReadInvalidDevice(t *testing.T) {
	sim, p := startSim(t, "fx3")
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{Name: "plc1", ProfileName: "prof"}, nil)
	sdk.On("GetProfileByName", "prof").Return(models.DeviceProfile{DeviceResources: []models.DeviceResource{
		res("Int16", "RW", at("X", "18")),
	}}, nil)
	d := &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 30 * time.Second}
	require.NoError(t, d.addDevice("plc1", proto(p), models.Locked))
	for _, a := range []map[string]any{at("D", "0"), at("D", "1")} {
		_, err := readOneL2(t, d, p, "Int16", a)
		assert.ErrorContains(t, err, "resource")
	}
	assert.Empty(t, sim.Log())
}

// An unregistered device is registered from the protocols of the first read; one bad request fails the whole call.
func TestL2ReadRegistersAndFailsWhole(t *testing.T) {
	sim, p := startSim(t, "q")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, sim.SetWords("D", 0, 11, 22))
	reqs := []sdkModels.CommandRequest{
		{DeviceResourceName: "a", Type: "Uint16", Attributes: at("D", "0")},
		{DeviceResourceName: "b", Type: "Uint16", Attributes: at("D", "1")},
	}
	cvs, err := d.HandleReadCommands("plc1", proto(p), reqs)
	require.NoError(t, err)
	require.Len(t, cvs, 2)
	assert.Equal(t, []any{uint16(11), uint16(22)}, []any{cvs[0].Value, cvs[1].Value})
	assert.Contains(t, d.reg.devices, "plc1")

	reqs = append(reqs, sdkModels.CommandRequest{DeviceResourceName: "c", Type: "Int64", Attributes: at("D", "2")})
	cvs, err = d.HandleReadCommands("plc1", nil, reqs)
	assert.Nil(t, cvs)
	assert.ErrorContains(t, err, "melsec: resource c: ")

	_, err = d.HandleReadCommands("other", proto(with(p, props{"Port": "0"})), reqs[:1])
	assert.ErrorContains(t, err, "Port=0")
}
