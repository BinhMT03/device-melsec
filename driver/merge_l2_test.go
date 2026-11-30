// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/plcsim"
	sdkModels "github.com/edgexfoundry/device-sdk-go/v4/pkg/models"
)

func rq(name, vt string, attrs map[string]any) sdkModels.CommandRequest {
	return sdkModels.CommandRequest{DeviceResourceName: name, Type: vt, Attributes: attrs}
}

// readAll reads reqs in one call and returns the values and the number of requests the PLC saw.
func readAll(t *testing.T, sim *plcsim.Sim, d *Driver, p props, reqs []sdkModels.CommandRequest) ([]any, int) {
	t.Helper()
	e, err := d.lookup("plc1", proto(p))
	require.NoError(t, err)
	_, err = e.cli.Identify() // connect now so the session's identify is not counted below
	require.NoError(t, err)
	before := len(sim.Log())
	cvs, err := d.HandleReadCommands("plc1", proto(p), reqs)
	require.NoError(t, err)
	require.Len(t, cvs, len(reqs))
	out := make([]any, len(cvs))
	for i, cv := range cvs {
		assert.Equal(t, reqs[i%len(reqs)].DeviceResourceName, cv.DeviceResourceName)
		out[i] = cv.Value
	}
	return out, len(sim.Log()) - before
}

// TestL2MergeEqualValues: merged and unmerged (one call per resource) reads agree on every preset, with fewer requests.
func TestL2MergeEqualValues(t *testing.T) {
	for _, preset := range presets {
		t.Run(preset, func(t *testing.T) {
			sim, p := startSim(t, preset)
			d, _ := newTestDriver(t, assert.AnError)
			require.NoError(t, sim.SetWords("D", 200, 1, 0xFFFF, 0x5678, 0x1234, 0x4241, 0x4443))
			reqs := []sdkModels.CommandRequest{
				rq("a", "Uint16", at("D", "200")),
				rq("b", "Int16", at("D", "201")),
				rq("c", "Uint32", at("D", "202")),
				rq("s", "String", at("D", "204", "length", 4)),
				rq("t", "Bool", at("D", "201", "bit", 15)), // overlaps b
			}
			merged, nMerged := readAll(t, sim, d, p, reqs)
			var single []any
			nSingle := 0
			for _, r := range reqs {
				v, n := readAll(t, sim, d, p, []sdkModels.CommandRequest{r})
				single, nSingle = append(single, v...), nSingle+n
			}
			assert.Equal(t, single, merged)
			assert.Equal(t, []any{uint16(1), int16(-1), uint32(0x12345678), "ABCD", true}, merged)
			assert.Equal(t, 1, nMerged)
			assert.Equal(t, len(reqs), nSingle)
		})
	}
}

// TestL2MergeMixed: bit and dword resources stay unmerged, word resources around them merge, order is kept.
func TestL2MergeMixed(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, sim.SetWords("D", 10, 7, 8))
	require.NoError(t, sim.SetBits("M", 0, true, false, true))
	require.NoError(t, sim.SetWords("LCN", 4, 0xFFFE, 0xFFFF))
	got, n := readAll(t, sim, d, p, []sdkModels.CommandRequest{
		rq("w1", "Uint16", at("D", "10")),
		rq("bits", "BoolArray", at("M", "0", "length", 3)),
		rq("dw", "Int32", at("LCN", "4")),
		rq("w2", "Uint16", at("D", "11")),
	})
	assert.Equal(t, []any{uint16(7), []bool{true, false, true}, int32(-2), uint16(8)}, got)
	assert.Equal(t, 3, n, "D10-D11 merged; bit read and dword read separate")
}

// TestL2MergeMaxGap: MaxGap bridges the unused words between two resources; the default 0 does not.
func TestL2MergeMaxGap(t *testing.T) {
	sim, p := startSim(t, "iqr")
	require.NoError(t, sim.SetWords("D", 300, 11, 0, 0, 0, 22))
	reqs := []sdkModels.CommandRequest{rq("a", "Uint16", at("D", "300")), rq("b", "Uint16", at("D", "304"))}
	for _, tc := range []struct{ gap, want int }{{0, 2}, {2, 2}, {3, 1}, {5, 1}} {
		d, _ := newTestDriver(t, assert.AnError)
		d.cfg.MelsecCustom.MaxGap = tc.gap
		got, n := readAll(t, sim, d, p, reqs)
		assert.Equal(t, []any{uint16(11), uint16(22)}, got)
		assert.Equal(t, tc.want, n, "MaxGap %d", tc.gap)
	}
}

// TestL2MergeFX3Segment: D7999/D8000 are never read in one request, even with a large MaxGap.
func TestL2MergeFX3Segment(t *testing.T) {
	sim, p := startSim(t, "fx3")
	d, _ := newTestDriver(t, assert.AnError)
	d.cfg.MelsecCustom.MaxGap = 100
	require.NoError(t, sim.SetWords("D", 7999, 5))
	require.NoError(t, sim.SetWords("D", 8000, 6))
	got, n := readAll(t, sim, d, p, []sdkModels.CommandRequest{rq("a", "Uint16", at("D", "7999")), rq("b", "Uint16", at("D", "8000"))})
	assert.Equal(t, []any{uint16(5), uint16(6)}, got)
	assert.Equal(t, 2, n)
}

// TestL2MergeLimitSplit: 40 two-word resources (80 words) are split at the FX3 limit of 64 words.
func TestL2MergeLimitSplit(t *testing.T) {
	sim, p := startSim(t, "fx3")
	d, _ := newTestDriver(t, assert.AnError)
	var reqs []sdkModels.CommandRequest
	for i := range 40 {
		require.NoError(t, sim.SetWords("D", uint32(400+2*i), uint16(i), 0))
		reqs = append(reqs, rq("r"+string(rune('A'+i)), "Uint32", at("D", strconv.Itoa(400+2*i))))
	}
	got, n := readAll(t, sim, d, p, reqs)
	for i, v := range got {
		assert.Equal(t, uint32(i), v)
	}
	assert.Equal(t, 2, n, "80 words at 64 per request")
}
