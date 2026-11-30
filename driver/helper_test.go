// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"testing"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/stretchr/testify/mock"

	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces/mocks"
)

// newMockSDK returns a mock SDK whose LoadCustomConfig fills ServiceConfig with custom.
func newMockSDK(t *testing.T, custom MelsecCustom) *mocks.DeviceServiceSDK {
	t.Helper()
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("LoggingClient").Return(logger.NewMockClient())
	sdk.On("LoadCustomConfig", mock.Anything, "MelsecCustom").Run(func(args mock.Arguments) {
		args.Get(0).(*ServiceConfig).MelsecCustom = custom
	}).Return(nil)
	return sdk
}
