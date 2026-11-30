// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"errors"
	"testing"

	bsmocks "github.com/edgexfoundry/go-mod-bootstrap/v4/bootstrap/interfaces/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces/mocks"
)

func secretDriver(t *testing.T, get func(sp *bsmocks.SecretProvider)) *Driver {
	t.Helper()
	sp := bsmocks.NewSecretProvider(t)
	get(sp)
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("SecretProvider").Return(sp)
	return &Driver{sdk: sdk}
}

func TestSecretOK(t *testing.T) {
	d := secretDriver(t, func(sp *bsmocks.SecretProvider) {
		sp.On("GetSecret", "plc1pw", "password").Return(map[string]string{"password": "XyzzY-4417"}, nil)
	})
	pw, err := d.remotePassword("plc1pw")
	require.NoError(t, err)
	assert.Equal(t, "XyzzY-4417", pw)
}

func TestSecretMissingSecret(t *testing.T) {
	d := secretDriver(t, func(sp *bsmocks.SecretProvider) {
		sp.On("GetSecret", "nope", "password").Return(nil, errors.New("secret not found"))
	})
	_, err := d.remotePassword("nope")
	require.ErrorContains(t, err, `secret "nope"`)
	assert.ErrorContains(t, err, "secret not found")
}

func TestSecretMissingKey(t *testing.T) {
	for _, m := range []map[string]string{{"other": "x"}, {"password": ""}, nil} {
		d := secretDriver(t, func(sp *bsmocks.SecretProvider) {
			sp.On("GetSecret", "plc1pw", "password").Return(m, nil)
		})
		_, err := d.remotePassword("plc1pw")
		require.ErrorContains(t, err, `has no key "password"`)
	}
}

func TestSecretNoProvider(t *testing.T) {
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("SecretProvider").Return(nil)
	_, err := (&Driver{sdk: sdk}).remotePassword("plc1pw")
	assert.ErrorContains(t, err, "secret provider not available")
}
