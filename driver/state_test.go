// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"errors"
	"testing"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces/mocks"
)

var (
	up   = models.OperatingState(models.Up)
	down = models.OperatingState(models.Down)
)

func stateDriver(t *testing.T) (*Driver, *mocks.DeviceServiceSDK) {
	sdk := mocks.NewDeviceServiceSDK(t)
	return &Driver{sdk: sdk, lc: logger.NewMockClient()}, sdk
}

// UP, UP, DOWN, DOWN, UP -> three SDK calls; the first event is always sent.
func TestStateDedupe(t *testing.T) {
	d, sdk := stateDriver(t)
	var got []models.OperatingState
	rec := func(args mock.Arguments) { got = append(got, args.Get(1).(models.OperatingState)) }
	sdk.On("UpdateDeviceOperatingState", "plc1", up).Run(rec).Return(nil)
	sdk.On("UpdateDeviceOperatingState", "plc1", down).Run(rec).Return(nil)
	for _, u := range []bool{true, true, false, false, true} {
		require.NoError(t, d.setOperatingState("plc1", u))
	}
	require.Equal(t, []models.OperatingState{up, down, up}, got)
}

func TestStateFirstEventDown(t *testing.T) {
	d, sdk := stateDriver(t)
	sdk.On("UpdateDeviceOperatingState", "plc1", down).Return(nil).Once()
	require.NoError(t, d.setOperatingState("plc1", false))
	require.NoError(t, d.setOperatingState("plc1", false))
}

// An SDK error is logged, not returned, and not recorded, so the next event is sent again.
func TestStateSDKError(t *testing.T) {
	d, sdk := stateDriver(t)
	sdk.On("UpdateDeviceOperatingState", "plc1", up).Return(errors.New("boom")).Once()
	sdk.On("UpdateDeviceOperatingState", "plc1", up).Return(nil).Once()
	require.NoError(t, d.setOperatingState("plc1", true))
	require.NoError(t, d.setOperatingState("plc1", true))
}

func TestStatePerDevice(t *testing.T) {
	d, sdk := stateDriver(t)
	sdk.On("UpdateDeviceOperatingState", "a", up).Return(nil).Once()
	sdk.On("UpdateDeviceOperatingState", "b", up).Return(nil).Once()
	sdk.On("UpdateDeviceOperatingState", "a", down).Return(nil).Once()
	for _, c := range []struct {
		n  string
		up bool
	}{{"a", true}, {"b", true}, {"a", true}, {"a", false}, {"b", true}} {
		require.NoError(t, d.setOperatingState(c.n, c.up))
	}
}
