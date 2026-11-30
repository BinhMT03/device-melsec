// SPDX-License-Identifier: Apache-2.0

// File secret.go: remote password from the EdgeX secret store (REQ-34).

package driver

import (
	"errors"
	"fmt"
)

// remotePassword fetches key `password` of the named secret (spec/05 §7, spec/06 §2.1). Errors name the secret,
// never its value.
func (d *Driver) remotePassword(name string) (string, error) {
	sp := d.sdk.SecretProvider()
	if sp == nil {
		return "", errors.New("melsec: secret provider not available")
	}
	m, err := sp.GetSecret(name, "password")
	if err != nil {
		return "", fmt.Errorf("melsec: secret %q: %w", name, err)
	}
	pw, ok := m["password"]
	if !ok || pw == "" {
		return "", fmt.Errorf("melsec: secret %q has no key %q", name, "password")
	}
	return pw, nil
}
