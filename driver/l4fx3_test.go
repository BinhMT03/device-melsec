// SPDX-License-Identifier: Apache-2.0

// L4 tests of the driver against a real FX3U + FX3U-ENET-ADP (design/driver.md §5, modelled on melsec/internal/l4fx3).
// Every test skips unless MELSEC_L4_FX3_ADDR is set, so `make test` stays offline.
//
//	MELSEC_L4_FX3_ADDR=10.1.1.5:5000 go test -count=1 -v ./driver/ -run '^TestL4FX3'
//	MELSEC_L4_FX3_WRITE=D7000-D7099,M7000-M7099   enables write tests, inside the Owner-approved range only
package driver

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces/mocks"
	sdkModels "github.com/edgexfoundry/device-sdk-go/v4/pkg/models"
)

// l4Approved is the Owner-approved write range on the bench PLC; no environment variable widens it.
const l4Approved = "D7000-D7099,M7000-M7099"

type l4Range struct {
	dev    string
	lo, hi int
}

func l4Ranges(spec string) ([]l4Range, error) {
	var out []l4Range
	for _, part := range strings.Split(spec, ",") {
		dev, rest := part[:min(1, len(part))], strings.TrimPrefix(part, part[:min(1, len(part))])
		lo, hi, ok := strings.Cut(rest, "-")
		l, err1 := strconv.Atoi(lo)
		h, err2 := strconv.Atoi(strings.TrimPrefix(hi, dev))
		if !ok || err1 != nil || err2 != nil || l > h || (dev != "D" && dev != "M") {
			return nil, fmt.Errorf("range %q: want e.g. D7000-D7099", part)
		}
		out = append(out, l4Range{dev, l, h})
	}
	return out, nil
}

func (r l4Range) covers(dev string, lo, hi int) bool { return r.dev == dev && lo >= r.lo && hi <= r.hi }

// l4Footprint returns the device and the points (words on D, bits on M) a write of vt at addr occupies; length is the
// array or string length attribute (0 = none). Only D with word types and M with Bool types are writable on the bench.
func l4Footprint(dev, addr, vt string, length int) (start, n int, err error) {
	if start, err = strconv.Atoi(addr); err != nil {
		return 0, 0, fmt.Errorf("address %q is not decimal", addr)
	}
	one := func(k int) int { return max(length, 1) * k }
	switch {
	case dev == "M" && vt == "Bool":
		return start, 1, nil
	case dev == "M" && vt == "BoolArray":
		return start, one(1), nil
	case dev == "D":
		switch vt {
		case "Int16", "Uint16":
			return start, 1, nil
		case "Int32", "Uint32", "Float32":
			return start, 2, nil
		case "Int16Array", "Uint16Array", "String":
			return start, one(1), nil
		case "Int32Array", "Uint32Array", "Float32Array":
			return start, one(2), nil
		}
	}
	return 0, 0, fmt.Errorf("%s %s is not writable in L4", dev, vt)
}

// l4Guard refuses a write unless every point lies in a range of env AND in the hard-coded approved range. Y, any other
// device and any other address fail. Every write helper calls it before any I/O.
func l4Guard(env, dev, addr, vt string, length int) error {
	start, n, err := l4Footprint(dev, addr, vt, length)
	if err != nil {
		return fmt.Errorf("write refused: %w", err)
	}
	for _, spec := range []string{env, l4Approved} {
		rs, err := l4Ranges(spec)
		if err != nil {
			return fmt.Errorf("write refused: %w", err)
		}
		ok := false
		for _, r := range rs {
			ok = ok || r.covers(dev, start, start+n-1)
		}
		if !ok {
			return fmt.Errorf("write refused: %s%d x%d is outside %q", dev, start, n, spec)
		}
	}
	return nil
}

// This test never skips: the guard is the safety of every L4 write.
func TestL4FX3WriteGuard(t *testing.T) {
	const env = "D7000-D7099,M7000-M7099"
	ok := []struct {
		dev, addr, vt string
		length        int
	}{
		{"D", "7000", "Int16", 0}, {"D", "7099", "Uint16", 0}, {"D", "7098", "Float32", 0}, {"D", "7090", "String", 10},
		{"D", "7050", "Int32Array", 25}, {"M", "7000", "Bool", 0}, {"M", "7096", "BoolArray", 4},
	}
	for _, c := range ok {
		assert.NoError(t, l4Guard(env, c.dev, c.addr, c.vt, c.length), "%v", c)
	}
	bad := []struct {
		env, dev, addr, vt string
		length             int
	}{
		{env, "Y", "0", "Bool", 0}, // Y is never written
		{env, "Y", "7000", "Bool", 0},
		{env, "X", "7000", "Bool", 0},
		{env, "D", "6999", "Int16", 0}, // below
		{env, "D", "7100", "Int16", 0}, // above
		{env, "D", "7099", "Int32", 0}, // straddles the end
		{env, "D", "7090", "String", 11},
		{env, "M", "7099", "BoolArray", 2},
		{env, "M", "7000", "Uint16", 0}, // word access to M
		{env, "D", "7000", "Bool", 0},   // bit of a word
		{env, "D", "x", "Int16", 0},
		{env, "CN", "200", "Int32", 0},
		{"", "D", "7000", "Int16", 0},            // env empty
		{"D7000-D7009", "D", "7010", "Int16", 0}, // inside approved, outside env
		{"D6000-D7999", "D", "6000", "Int16", 0}, // inside env, outside approved
		{"D0-D9999,M0-M9999", "M", "0", "Bool", 0},
		{"garbage", "D", "7000", "Int16", 0},
	}
	for _, c := range bad {
		assert.Error(t, l4Guard(c.env, c.dev, c.addr, c.vt, c.length), "%v", c)
	}
}

func TestL4FX3Ranges(t *testing.T) {
	r, err := l4Ranges("D7000-D7099,M7000-M7099")
	require.NoError(t, err)
	assert.Equal(t, []l4Range{{"D", 7000, 7099}, {"M", 7000, 7099}}, r)
	for _, s := range []string{"", "D7000", "D7099-D7000", "Y1-Y2", "D1-M2", "D-D"} {
		_, err := l4Ranges(s)
		assert.Error(t, err, s)
	}
}

// l4Env returns the host and port, or skips.
func l4Env(t *testing.T) (host, port string) {
	t.Helper()
	a := os.Getenv("MELSEC_L4_FX3_ADDR")
	if a == "" {
		t.Skip("MELSEC_L4_FX3_ADDR not set: L4 not run")
	}
	host, port, err := net.SplitHostPort(a)
	require.NoError(t, err, "MELSEC_L4_FX3_ADDR")
	return host, port
}

type l4 struct {
	d  *Driver
	p  props
	up chan struct{} // closed on the first UP
}

// newL4 pauses 1 s (the ADP reuses connections slowly, OQ-48), builds a driver against the bench PLC and removes the
// device at the end. One device, one connection at a time.
func newL4(t *testing.T) *l4 {
	t.Helper()
	host, port := l4Env(t)
	time.Sleep(time.Second)
	x := &l4{p: with(base("FX3"), props{"Address": host, "Port": port}), up: make(chan struct{})}
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{}, assert.AnError).Maybe()
	sdk.On("UpdateDeviceOperatingState", "plc1", mock.Anything).Run(func(a mock.Arguments) {
		if a.Get(1) == models.OperatingState(models.Up) {
			select {
			case <-x.up:
			default:
				close(x.up)
			}
		}
	}).Return(nil).Maybe()
	x.d = &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 5 * time.Second}
	t.Cleanup(func() { assert.NoError(t, x.d.RemoveDevice("plc1", proto(x.p))) })
	return x
}

func (x *l4) read(vt string, attrs map[string]any) (any, error) {
	cvs, err := x.d.HandleReadCommands("plc1", proto(x.p), []sdkModels.CommandRequest{{DeviceResourceName: "r", Type: vt, Attributes: attrs}})
	if err != nil {
		return nil, err
	}
	if len(cvs) != 1 {
		return nil, fmt.Errorf("got %d values", len(cvs))
	}
	return cvs[0].Value, nil
}

func l4WriteEnv(t *testing.T) string {
	t.Helper()
	env := os.Getenv("MELSEC_L4_FX3_WRITE")
	if env == "" {
		t.Skip("MELSEC_L4_FX3_WRITE not set: write tests not run")
	}
	return env
}

// write is the only write path of the L4 tests: it needs MELSEC_L4_FX3_WRITE and passes l4Guard before any I/O.
func (x *l4) write(t *testing.T, vt string, attrs map[string]any, v any) error {
	t.Helper()
	env := l4WriteEnv(t)
	length, _ := attrs["length"].(int)
	if err := l4Guard(env, fmt.Sprint(attrs["device"]), fmt.Sprint(attrs["address"]), vt, length); err != nil {
		t.Fatalf("%v", err) // before any I/O
	}
	cv, err := sdkModels.NewCommandValue("r", vt, v)
	require.NoError(t, err)
	return x.d.HandleWriteCommands("plc1", proto(x.p), []sdkModels.CommandRequest{{DeviceResourceName: "r", Type: vt, Attributes: attrs}}, []*sdkModels.CommandValue{cv})
}

// snapshot reads the raw footprint of a write (words on D, bits on M) and restores it in t.Cleanup, verifying the restore.
func (x *l4) snapshot(t *testing.T, vt string, attrs map[string]any) {
	t.Helper()
	dev, length := fmt.Sprint(attrs["device"]), 0
	length, _ = attrs["length"].(int)
	start, n, err := l4Footprint(dev, fmt.Sprint(attrs["address"]), vt, length)
	require.NoError(t, err)
	rawT, raw := "Uint16Array", at(dev, strconv.Itoa(start), "length", n)
	if dev == "M" {
		rawT = "BoolArray"
	}
	require.NoError(t, l4Guard(l4WriteEnv(t), dev, strconv.Itoa(start), rawT, n), "guard before the first read")
	orig, err := x.read(rawT, raw)
	require.NoError(t, err, "read the original before writing")
	t.Cleanup(func() {
		if err := x.write(t, rawT, raw, orig); err != nil {
			t.Errorf("RESTORE FAILED %s%d x%d: %v (original %v)", dev, start, n, err, orig)
			return
		}
		if now, err := x.read(rawT, raw); err != nil || fmt.Sprint(now) != fmt.Sprint(orig) {
			t.Errorf("RESTORE NOT VERIFIED %s%d x%d: now %v err %v, original %v", dev, start, n, now, err, orig)
		}
	})
}

func TestL4FX3Connect(t *testing.T) {
	x := newL4(t)
	e, err := x.d.lookup("plc1", proto(x.p))
	require.NoError(t, err)
	m, err := e.cli.Identify() // 15H
	require.NoError(t, err)
	assert.Equal(t, uint16(0xF3), m.Code, "FX3U")
	select {
	case <-x.up:
	case <-time.After(time.Second):
		t.Fatal("no OperatingState UP")
	}
}

// One resource per FX3 device group; Y, X and S are only read.
func TestL4FX3Read(t *testing.T) {
	x := newL4(t)
	for _, c := range []struct {
		name, vt string
		attrs    map[string]any
	}{
		{"X0 Bool", "Bool", at("X", "0")},
		{"X20 Uint16", "Uint16", at("X", "20")},
		{"Y0 Bool", "Bool", at("Y", "0")},
		{"M0 Bool", "Bool", at("M", "0")},
		{"M7000 BoolArray", "BoolArray", at("M", "7000", "length", 8)},
		{"S0 Bool", "Bool", at("S", "0")},
		{"TS0 Bool", "Bool", at("TS", "0")},
		{"TN0 Uint16", "Uint16", at("TN", "0")},
		{"CS0 Bool", "Bool", at("CS", "0")},
		{"CN0 Uint16", "Uint16", at("CN", "0")},
		{"CN200 Int32", "Int32", at("CN", "200")},
		{"D0 Uint16", "Uint16", at("D", "0")},
		{"D7000 Uint16Array", "Uint16Array", at("D", "7000", "length", 4)},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, err := x.read(c.vt, c.attrs)
			require.NoError(t, err)
			t.Logf("%s = %v", c.name, v)
		})
	}
}

func TestL4FX3WriteWords(t *testing.T) {
	x := newL4(t)
	for _, c := range []struct {
		name, vt string
		attrs    map[string]any
		v        any
	}{
		{"Int16", "Int16", at("D", "7000"), int16(-1234)},
		{"Uint16", "Uint16", at("D", "7001"), uint16(0xA5A5)},
		{"Int32", "Int32", at("D", "7002"), int32(-70000)},
		{"Uint32", "Uint32", at("D", "7004"), uint32(0x12345678)},
		{"Float32", "Float32", at("D", "7006"), float32(0.75)},
		{"String", "String", at("D", "7010", "length", 4), "L4TEST12"},
		{"Int16Array", "Int16Array", at("D", "7020", "length", 3), []int16{1, -1, 32767}},
		{"Uint16Array", "Uint16Array", at("D", "7030", "length", 3), []uint16{7, 8, 9}},
		{"Int32Array", "Int32Array", at("D", "7040", "length", 2), []int32{1, -1}},
		{"Uint32Array", "Uint32Array", at("D", "7050", "length", 2), []uint32{1, 65536}},
		{"Float32Array", "Float32Array", at("D", "7060", "length", 2), []float32{0.75, -0.75}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x.snapshot(t, c.vt, c.attrs) // skips here without MELSEC_L4_FX3_WRITE (via write)
			require.NoError(t, x.write(t, c.vt, c.attrs, c.v))
			got, err := x.read(c.vt, c.attrs)
			require.NoError(t, err)
			assert.Equal(t, c.v, got)
		})
	}
}

func TestL4FX3WriteBits(t *testing.T) {
	x := newL4(t)
	for _, c := range []struct {
		name, vt string
		attrs    map[string]any
		v        any
	}{
		{"Bool M", "Bool", at("M", "7000"), true},
		{"BoolArray M", "BoolArray", at("M", "7010", "length", 4), []bool{true, false, true, true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x.snapshot(t, c.vt, c.attrs)
			require.NoError(t, x.write(t, c.vt, c.attrs, c.v))
			got, err := x.read(c.vt, c.attrs)
			require.NoError(t, err)
			assert.Equal(t, c.v, got)
		})
	}
}

// Close the connection from the client side; the next read must reconnect, within a few backoff periods.
func TestL4FX3Reconnect(t *testing.T) {
	x := newL4(t)
	_, err := x.read("Uint16", at("D", "0"))
	require.NoError(t, err)
	e, err := x.d.lookup("plc1", proto(x.p))
	require.NoError(t, err)
	require.NoError(t, e.cli.Close(false))
	var last error
	for i := range 5 {
		if _, last = x.read("Uint16", at("D", "0")); last == nil {
			t.Logf("reconnected on attempt %d", i+1)
			return
		}
		time.Sleep(1200 * time.Millisecond)
	}
	t.Fatalf("no reconnect: %v", last)
}
