// SPDX-License-Identifier: Apache-2.0

package driver

import "github.com/edgexfoundry/go-mod-core-contracts/v4/models"

// setOperatingState reports UP or DOWN to core-metadata (design §3.6). Only a change from the last value sent for the
// device is forwarded (the first event always is). An SDK error is logged, not returned: the state is advisory.
func (d *Driver) setOperatingState(name string, up bool) error {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if last, ok := d.lastState[name]; ok && last == up {
		return nil
	}
	st := models.OperatingState(models.Down)
	if up {
		st = models.Up
	}
	if err := d.sdk.UpdateDeviceOperatingState(name, st); err != nil {
		d.lc.Errorf("device %s: update OperatingState %s: %v", name, st, err)
		return nil // not recorded: the next event retries
	}
	if d.lastState == nil {
		d.lastState = map[string]bool{}
	}
	d.lastState[name] = up
	return nil
}
