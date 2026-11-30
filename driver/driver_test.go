// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces"
)

var validCustom = MelsecCustom{MaxGap: 0, ReconnectBackoffMin: "1s", ReconnectBackoffMax: "30s"}

func TestDriverImplementsProtocolDriver(t *testing.T) {
	var _ interfaces.ProtocolDriver = New()
}

func TestDriverInitialize(t *testing.T) {
	d := New()
	require.NoError(t, d.Initialize(newMockSDK(t, validCustom)))
	assert.Equal(t, "1s", d.backoffMin.String())
	assert.Equal(t, "30s", d.backoffMax.String())
}

func TestDriverInitializeRejects(t *testing.T) {
	tests := map[string]MelsecCustom{
		"min > max":     {ReconnectBackoffMin: "31s", ReconnectBackoffMax: "30s"},
		"min zero":      {ReconnectBackoffMin: "0s", ReconnectBackoffMax: "30s"},
		"negative gap":  {MaxGap: -1, ReconnectBackoffMin: "1s", ReconnectBackoffMax: "30s"},
		"bad duration":  {ReconnectBackoffMin: "x", ReconnectBackoffMax: "30s"},
		"empty section": {},
	}
	for name, c := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, New().Initialize(newMockSDK(t, c)))
		})
	}
}

func TestDriverDiscoverAndLifecycle(t *testing.T) {
	sdk := newMockSDK(t, validCustom)
	sdk.On("Devices").Return(nil)
	d := New()
	require.NoError(t, d.Initialize(sdk))
	assert.EqualError(t, d.Discover(), "discovery not supported")
	assert.NoError(t, d.Start())
	assert.NoError(t, d.Stop(true))
}
