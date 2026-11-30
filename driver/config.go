// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"errors"
	"fmt"
	"time"
)

// ServiceConfig is the wrapper the SDK needs: one field named like the configuration section.
type ServiceConfig struct {
	MelsecCustom MelsecCustom
}

// MelsecCustom is the driver configuration (docs/spec/06-service-requirements.md §2.2), read once at Initialize.
// Durations are strings ("1s") and parsed in Validate, so decoding does not depend on the config provider's duration hook.
type MelsecCustom struct {
	MaxGap              int
	ReconnectBackoffMin string
	ReconnectBackoffMax string
}

// UpdateFromRaw implements interfaces.UpdatableConfig.
func (c *ServiceConfig) UpdateFromRaw(rawConfig interface{}) bool {
	cfg, ok := rawConfig.(*ServiceConfig)
	if !ok {
		return false
	}
	*c = *cfg
	return true
}

// Validate checks MaxGap >= 0 and 0 < ReconnectBackoffMin <= ReconnectBackoffMax and returns the parsed backoffs.
func (c MelsecCustom) Validate() (backoffMin, backoffMax time.Duration, err error) {
	if c.MaxGap < 0 {
		return 0, 0, fmt.Errorf("MelsecCustom.MaxGap %d: must be >= 0", c.MaxGap)
	}
	if backoffMin, err = time.ParseDuration(c.ReconnectBackoffMin); err != nil {
		return 0, 0, fmt.Errorf("MelsecCustom.ReconnectBackoffMin: %w", err)
	}
	if backoffMax, err = time.ParseDuration(c.ReconnectBackoffMax); err != nil {
		return 0, 0, fmt.Errorf("MelsecCustom.ReconnectBackoffMax: %w", err)
	}
	if backoffMin <= 0 || backoffMin > backoffMax {
		return 0, 0, errors.New("MelsecCustom: need 0 < ReconnectBackoffMin <= ReconnectBackoffMax")
	}
	return backoffMin, backoffMax, nil
}
