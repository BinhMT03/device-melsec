// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/mc1e"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/plcsim"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/slmp"
	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces/mocks"
	sdkModels "github.com/edgexfoundry/device-sdk-go/v4/pkg/models"
)

// wreq builds one request/parameter pair named name.
func wreq(t *testing.T, name, vt string, attrs map[string]any, v any) (sdkModels.CommandRequest, *sdkModels.CommandValue) {
	t.Helper()
	cv, err := sdkModels.NewCommandValue(name, vt, v)
	require.NoError(t, err)
	return sdkModels.CommandRequest{DeviceResourceName: name, Type: vt, Attributes: attrs}, cv
}

// writeOneL2 writes one resource named "r" through HandleWriteCommands.
func writeOneL2(t *testing.T, d *Driver, p props, vt string, attrs map[string]any, v any) error {
	t.Helper()
	req, cv := wreq(t, "r", vt, attrs, v)
	return d.HandleWriteCommands("plc1", proto(p), []sdkModels.CommandRequest{req}, []*sdkModels.CommandValue{cv})
}

type wcase struct {
	name  string
	vt    string
	attrs map[string]any
	value any
	sym   string // simulator memory to verify
	no    uint32
	words []uint16 // expected words, or
	bits  []bool   // expected bits
}

// writeCases run on every preset: D and M exist everywhere (same value mapping as commonL2).
var writeCases = []wcase{
	{name: "Int16 FFFF", vt: "Int16", attrs: at("D", "100"), value: int16(-1), sym: "D", no: 100, words: []uint16{0xFFFF}},
	{name: "Uint16", vt: "Uint16", attrs: at("D", "101"), value: uint16(0x8001), sym: "D", no: 101, words: []uint16{0x8001}},
	{name: "Int32 -2", vt: "Int32", attrs: at("D", "102"), value: int32(-2), sym: "D", no: 102, words: []uint16{0xFFFE, 0xFFFF}},
	{name: "Uint32 low word first", vt: "Uint32", attrs: at("D", "104"), value: uint32(0x12345678), sym: "D", no: 104, words: []uint16{0x5678, 0x1234}},
	{name: "Float32 0.75", vt: "Float32", attrs: at("D", "106"), value: float32(0.75), sym: "D", no: 106, words: []uint16{0, 0x3F40}},
	{name: "Int16Array", vt: "Int16Array", attrs: at("D", "110", "length", 3), value: []int16{1, -1, 32767}, sym: "D", no: 110, words: []uint16{1, 0xFFFF, 0x7FFF}},
	{name: "Uint16Array", vt: "Uint16Array", attrs: at("D", "113", "length", 2), value: []uint16{7, 8}, sym: "D", no: 113, words: []uint16{7, 8}},
	{name: "Int32Array", vt: "Int32Array", attrs: at("D", "120", "length", 2), value: []int32{1, -1}, sym: "D", no: 120, words: []uint16{1, 0, 0xFFFF, 0xFFFF}},
	{name: "Uint32Array", vt: "Uint32Array", attrs: at("D", "124", "length", 2), value: []uint32{1, 65536}, sym: "D", no: 124, words: []uint16{1, 0, 0, 1}},
	{name: "Float32Array", vt: "Float32Array", attrs: at("D", "130", "length", 2), value: []float32{0.75, -0.75}, sym: "D", no: 130, words: []uint16{0, 0x3F40, 0, 0xBF40}},
	{name: "String exact", vt: "String", attrs: at("D", "140", "length", 2), value: "ABCD", sym: "D", no: 140, words: []uint16{0x4241, 0x4443}},
	{name: "String NUL padded", vt: "String", attrs: at("D", "143", "length", 3), value: "AB", sym: "D", no: 143, words: []uint16{0x4241, 0, 0}},
	{name: "Bool M", vt: "Bool", attrs: at("M", "10"), value: true, sym: "M", no: 10, bits: []bool{true}},
	{name: "BoolArray M", vt: "BoolArray", attrs: at("M", "16", "length", 4), value: []bool{true, false, true, true}, sym: "M", no: 16, bits: []bool{true, false, true, true}},
	{name: "Uint16 word access to M32", vt: "Uint16", attrs: at("M", "32"), value: uint16(0xA5A5), sym: "M", no: 32, words: []uint16{0xA5A5}},
}

// verifyW checks the simulator memory and the read-back through HandleReadCommands.
func verifyW(t *testing.T, sim *plcsim.Sim, d *Driver, p props, tc wcase) {
	t.Helper()
	if tc.bits != nil {
		got, err := sim.Bits(tc.sym, tc.no, len(tc.bits))
		require.NoError(t, err)
		assert.Equal(t, tc.bits, got)
	} else {
		got, err := sim.Words(tc.sym, tc.no, len(tc.words))
		require.NoError(t, err)
		assert.Equal(t, tc.words, got)
	}
	back, err := readOneL2(t, d, p, tc.vt, tc.attrs)
	require.NoError(t, err)
	assert.Equal(t, tc.value, back, "read back")
}

func runWriteL2(t *testing.T, sim *plcsim.Sim, d *Driver, p props, cases []wcase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, writeOneL2(t, d, p, tc.vt, tc.attrs, tc.value))
			verifyW(t, sim, d, p, tc)
		})
	}
}

func TestL2WriteValues(t *testing.T) {
	for _, preset := range presets {
		t.Run(preset, func(t *testing.T) {
			sim, p := startSim(t, preset)
			d, _ := newTestDriver(t, assert.AnError)
			runWriteL2(t, sim, d, p, writeCases)
		})
	}
}

// TestL2WriteFX3: CN200+ are 32-bit counters (sim memory index 200+2(n-200)), octal Y, D7999.
func TestL2WriteFX3(t *testing.T) {
	sim, p := startSim(t, "fx3")
	d, _ := newTestDriver(t, assert.AnError)
	runWriteL2(t, sim, d, p, []wcase{
		{name: "CN200 Int32", vt: "Int32", attrs: at("CN", "200"), value: int32(-1), sym: "CN", no: 200, words: []uint16{0xFFFF, 0xFFFF}},
		{name: "CN201 Uint32", vt: "Uint32", attrs: at("CN", "201"), value: uint32(0x12345678), sym: "CN", no: 202, words: []uint16{0x5678, 0x1234}},
		{name: "CN200 Uint32Array", vt: "Uint32Array", attrs: at("CN", "200", "length", 2), value: []uint32{1, 2}, sym: "CN", no: 200, words: []uint16{1, 0, 2, 0}},
		{name: "D7999 Int16", vt: "Int16", attrs: at("D", "7999"), value: int16(-32768), sym: "D", no: 7999, words: []uint16{0x8000}},
		{name: "M0 Bool", vt: "Bool", attrs: at("M", "0"), value: true, sym: "M", no: 0, bits: []bool{true}},
	})
	// D8000 is the special range: rejected before any send.
	n := len(sim.Log())
	err := writeOneL2(t, d, p, "Uint16", at("D", "8000"), uint16(1))
	assert.ErrorContains(t, err, "melsec: resource r: ")
	assert.ErrorContains(t, err, "8000")
	assert.Len(t, sim.Log(), n, "rejected before any send")
}

// TestL2WriteDWord: Int32/Uint32 on dword devices use the dword write (design §3.5).
func TestL2WriteDWord(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	for _, tc := range []struct {
		vt    string
		attr  map[string]any
		v     any
		sym   string
		no    uint32
		words []uint16
	}{
		{"Int32", at("LCN", "4"), int32(-2), "LCN", 4, []uint16{0xFFFE, 0xFFFF}},
		{"Uint32", at("LZ", "1"), uint32(0x12345678), "LZ", 1, []uint16{0x5678, 0x1234}},
	} {
		require.NoError(t, writeOneL2(t, d, p, tc.vt, tc.attr, tc.v))
		got, err := sim.Words(tc.sym, tc.no, 2)
		require.NoError(t, err)
		assert.Equal(t, tc.words, got)
		back, err := readOneL2(t, d, p, tc.vt, tc.attr)
		require.NoError(t, err)
		assert.Equal(t, tc.v, back)
	}
}

// TestL2WriteRejectedBeforeSend: S on 3E/4E is read only; bad values and attributes; a mismatching array.
func TestL2WriteRejectedBeforeSend(t *testing.T) {
	sim, p := startSim(t, "q")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, writeOneL2(t, d, p, "Uint16", at("D", "0"), uint16(1))) // registers, identify done
	n := len(sim.Log())
	for _, tc := range []struct {
		name  string
		vt    string
		attrs map[string]any
		v     any
		want  string
	}{
		{"S read only", "Bool", at("S", "0"), true, "read only"},
		{"unknown device", "Uint16", at("ZZ", "0"), uint16(1), "ZZ"},
		{"bit in word", "Bool", at("D", "0", "bit", 1), true, "readWrite"},
		{"string too long", "String", at("D", "0", "length", 1), "ABC", "does not fit"},
		{"array length mismatch", "Uint16Array", at("D", "0", "length", 3), []uint16{1, 2}, "want"},
		{"over point limit", "Uint16Array", at("D", "0", "length", 100000), []uint16{1}, "melsec"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := writeOneL2(t, d, p, tc.vt, tc.attrs, tc.v)
			require.ErrorContains(t, err, "melsec: resource r: ")
			assert.ErrorContains(t, err, tc.want)
		})
	}
	assert.Len(t, sim.Log(), n, "rejected before any send")
}

// D-6: a device registered with an invalid profile fails every write with the stored reason, nothing is sent.
func TestL2WriteInvalidDevice(t *testing.T) {
	sim, p := startSim(t, "fx3")
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{Name: "plc1", ProfileName: "prof"}, nil)
	sdk.On("GetProfileByName", "prof").Return(models.DeviceProfile{DeviceResources: []models.DeviceResource{
		res("Int16", "RW", at("X", "18")),
	}}, nil)
	d := &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 30 * time.Second}
	require.NoError(t, d.addDevice("plc1", proto(p), models.Locked))
	assert.ErrorContains(t, writeOneL2(t, d, p, "Int16", at("D", "0"), int16(1)), "resource")
	assert.Empty(t, sim.Log())
}

// startSimOpts is startSim with simulator options (fault hooks).
func startSimOpts(t *testing.T, preset string, mod func(*plcsim.Options)) (*plcsim.Sim, props) {
	t.Helper()
	pr, err := plcsim.Preset(preset)
	require.NoError(t, err)
	o := plcsim.Options{Profile: pr}
	mod(&o)
	s := plcsim.New(o)
	addr, err := s.ListenTCP("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	family := map[string]string{"iqr": "iQ-R", "fx3": "FX3"}[preset]
	host, port, err := net.SplitHostPort(addr.String())
	require.NoError(t, err)
	return s, with(base(family), props{"Address": host, "Port": port})
}

// TestL2WritePartialFailure: the PLC refuses the third write; the error names the two parameters already written.
func TestL2WritePartialFailure(t *testing.T) {
	for _, tc := range []struct {
		preset string
		end    string
		mod    func(*plcsim.Options)
	}{
		{"iqr", "C051H", func(o *plcsim.Options) {
			n := 0
			o.OnRequest = func(r slmp.Request) plcsim.Fault {
				if r.Command != 0x1401 {
					return plcsim.Fault{}
				}
				if n++; n == 3 {
					return plcsim.Fault{EndCode: 0xC051}
				}
				return plcsim.Fault{}
			}
		}},
		{"fx3", "57H", func(o *plcsim.Options) {
			n := 0
			o.OnRequest1E = func(r mc1e.Request) plcsim.Fault {
				if r.Cmd != mc1e.WriteWords {
					return plcsim.Fault{}
				}
				if n++; n == 3 {
					return plcsim.Fault{EndCode: 0x57} // request error: not retried (60H would be, WI-12)
				}
				return plcsim.Fault{}
			}
		}},
	} {
		t.Run(tc.preset, func(t *testing.T) {
			sim, p := startSimOpts(t, tc.preset, tc.mod)
			d, _ := newTestDriver(t, assert.AnError)
			var reqs []sdkModels.CommandRequest
			var cvs []*sdkModels.CommandValue
			for i, name := range []string{"r1", "r2", "r3", "r4"} {
				req, cv := wreq(t, name, "Uint16", at("D", fmt.Sprint(200+i)), uint16(100+i))
				reqs, cvs = append(reqs, req), append(cvs, cv)
			}
			err := d.HandleWriteCommands("plc1", proto(p), reqs, cvs)
			require.ErrorContains(t, err, "melsec: resource r3: ")
			assert.ErrorContains(t, err, tc.end)
			assert.ErrorContains(t, err, "(already written: r1, r2)")
			got, werr := sim.Words("D", 200, 4)
			require.NoError(t, werr)
			assert.Equal(t, []uint16{100, 101, 0, 0}, got, "r4 is not attempted")
		})
	}
}

// TestL2WriteRunRefused: S-18, a write in RUN with online change disabled; the end code reaches the error.
func TestL2WriteRunRefused(t *testing.T) {
	for _, preset := range []string{"iqr", "q", "l", "fx5"} {
		t.Run(preset, func(t *testing.T) {
			sim, p := startSim(t, preset)
			d, _ := newTestDriver(t, assert.AnError)
			pr, err := plcsim.Preset(preset)
			require.NoError(t, err)
			sim.SetRun(true, false)
			err = writeOneL2(t, d, p, "Uint16", at("D", "300"), uint16(5))
			require.ErrorContains(t, err, "melsec: resource r: ")
			assert.ErrorContains(t, err, fmt.Sprintf("%04XH", pr.RunWriteEnd))
			got, werr := sim.Words("D", 300, 1)
			require.NoError(t, werr)
			assert.Equal(t, []uint16{0}, got)
			_, rerr := readOneL2(t, d, p, "Uint16", at("D", "300"))
			assert.NoError(t, rerr, "reads still work")
		})
	}
}
