// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"net"
	"testing"
	"time"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/plcsim"
	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces/mocks"
)

func startSim(t *testing.T, preset string) (*plcsim.Sim, props) {
	t.Helper()
	p, err := plcsim.Preset(preset)
	require.NoError(t, err)
	s := plcsim.New(plcsim.Options{Profile: p})
	addr, err := s.ListenTCP("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	family := map[string]string{"iqr": "iQ-R", "q": "Q", "l": "L", "fx5": "iQ-F", "fx3": "FX3"}[preset]
	host, port, err := net.SplitHostPort(addr.String())
	require.NoError(t, err)
	return s, with(base(family), props{"Address": host, "Port": port})
}

func newTestDriver(t *testing.T, devErr error) (*Driver, *mocks.DeviceServiceSDK) {
	t.Helper()
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{}, devErr).Maybe()
	sdk.On("UpdateDeviceOperatingState", "plc1", mock.Anything).Return(nil).Maybe() // the session's UP (design §2.6)
	return &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 30 * time.Second}, sdk
}

func TestAddDeviceValid(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, d.addDevice("plc1", proto(p), models.Unlocked))
	e, err := d.lookup("plc1", nil) // registered: protocols not needed
	require.NoError(t, err)
	assert.NoError(t, e.invalid)
	require.Eventually(t, func() bool { return len(sim.Log()) > 0 }, 5*time.Second, 5*time.Millisecond, "identify (0101) must reach the PLC")
}

func TestAddDeviceInvalidProtocol(t *testing.T) {
	d, _ := newTestDriver(t, nil)
	err := d.addDevice("plc1", proto(with(base("Q"), props{"Port": "0"})), models.Unlocked)
	require.ErrorContains(t, err, "Port=0")
	assert.Empty(t, d.reg.devices)
}

func TestAddDeviceLockedDoesNotDial(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, d.addDevice("plc1", proto(p), models.Locked))
	time.Sleep(100 * time.Millisecond)
	assert.Empty(t, sim.Log())
	assert.Contains(t, d.reg.devices, "plc1")
}

func TestAddDeviceFX3Identify(t *testing.T) {
	sim, p := startSim(t, "fx3")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, d.addDevice("plc1", proto(p), models.Unlocked))
	require.Eventually(t, func() bool { return len(sim.Log()) > 0 }, 5*time.Second, 5*time.Millisecond)
}

func TestRegistryReAddReplaces(t *testing.T) {
	d, _ := newTestDriver(t, assert.AnError)
	p := with(base("Q"), props{"Address": "127.0.0.1"})
	require.NoError(t, d.addDevice("plc1", proto(p), models.Locked))
	first := d.reg.devices["plc1"]
	require.NoError(t, d.addDevice("plc1", proto(with(p, props{"Port": "5001"})), models.Locked))
	second := d.reg.devices["plc1"]
	assert.NotSame(t, first, second)
	assert.Equal(t, "127.0.0.1:5001", second.cfg.Client.Addr)
	assert.Len(t, d.reg.devices, 1)
}

func TestRegistryLookupRegistersMissing(t *testing.T) {
	d, _ := newTestDriver(t, assert.AnError)
	_, err := d.lookup("plc1", nil)
	require.Error(t, err)
	e, err := d.lookup("plc1", proto(base("Q")))
	require.NoError(t, err)
	again, err := d.lookup("plc1", nil)
	require.NoError(t, err)
	assert.Same(t, e, again)
}

// D-6: a profile that fails validation keeps the device registered, with the error stored and no identify sent.
func TestAddDeviceInvalidProfileStaysRegistered(t *testing.T) {
	sim, p := startSim(t, "fx3")
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{Name: "plc1", ProfileName: "prof"}, nil)
	sdk.On("GetProfileByName", "prof").Return(models.DeviceProfile{DeviceResources: []models.DeviceResource{
		res("Int16", "RW", at("X", "18")), // X18 is not octal: invalid on FX3
	}}, nil)
	d := &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 30 * time.Second}
	require.NoError(t, d.addDevice("plc1", proto(p), models.Unlocked))
	e, err := d.lookup("plc1", nil)
	require.NoError(t, err)
	assert.ErrorContains(t, e.invalid, "resource")
	time.Sleep(100 * time.Millisecond)
	assert.Empty(t, sim.Log())
}
