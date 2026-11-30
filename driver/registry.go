// SPDX-License-Identifier: Apache-2.0

// File registry.go: owned by WI-08 (docs/design/driver.md §6).

package driver

import (
	"fmt"
	"sync"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
)

// entry is one registered device. invalid is a profile validation error (D-6): the device stays registered
// and every command on it fails with this error.
type entry struct {
	cfg     deviceConfig
	cli     *client.Client
	invalid error
}

type registry struct {
	mu      sync.Mutex
	devices map[string]*entry
}

// addDevice parses and validates the device, registers its client and starts identify (design §3.1, D-6, D-7).
func (d *Driver) addDevice(name string, protocols map[string]models.ProtocolProperties, adminState models.AdminState) error {
	e, err := d.register(name, protocols)
	if err != nil {
		return err
	}
	if e.invalid != nil {
		d.lc.Errorf("%v", e.invalid)
		return nil
	}
	if adminState != models.Locked {
		d.identifyAsync(name, e)
	}
	return nil
}

// identifyAsync connects and identifies in the background (D-7).
func (d *Driver) identifyAsync(name string, e *entry) {
	go func() {
		m, err := e.cli.Identify()
		if err != nil {
			d.lc.Warnf("melsec: device %s identify: %v", name, err)
			return
		}
		d.lc.Infof("melsec: device %s model=%s code=%04X", name, m.Name, m.Code)
	}()
}

// profileError validates the cached profile of device name for cfg (D-6); nil if it is not cached yet.
func (d *Driver) profileError(name string, cfg deviceConfig) error {
	// ProtocolDriver.AddDevice gets no profile name: look the device up in the SDK cache by name.
	dev, err := d.sdk.GetDeviceByName(name)
	if err != nil {
		return nil
	}
	profile, err := d.sdk.GetProfileByName(dev.ProfileName)
	if err != nil {
		return nil
	}
	if err := validateProfile(cfg.Client, profile); err != nil {
		return fmt.Errorf("melsec: device %s: %w", name, err)
	}
	return nil
}

// lookup returns the entry of name, registering it from protocols if missing (design §3.1).
func (d *Driver) lookup(name string, protocols map[string]models.ProtocolProperties) (*entry, error) {
	d.reg.mu.Lock()
	e := d.reg.devices[name]
	d.reg.mu.Unlock()
	if e != nil {
		return e, nil
	}
	return d.register(name, protocols)
}

// register parses protocols, validates the profile, builds the client and stores the entry, closing a replaced one.
func (d *Driver) register(name string, protocols map[string]models.ProtocolProperties) (*entry, error) {
	cfg, err := parseProtocol(protocols)
	if err != nil {
		return nil, fmt.Errorf("melsec: device %s: %w", name, err)
	}
	for _, w := range cfg.Warnings {
		d.lc.Warnf("melsec: device %s: %s", name, w)
	}
	e := &entry{cfg: cfg, invalid: d.profileError(name, cfg)}
	cc := cfg.Client
	cc.BackoffMin, cc.BackoffMax = d.backoffMin, d.backoffMax
	cc.Log = d.lc
	cc.OnState = func(up bool, _ error) { _ = d.setOperatingState(name, up) }
	if secret := cfg.PasswordSecret; secret != "" {
		cc.Password = func() (string, error) { return d.remotePassword(secret) }
	}
	e.cli = client.New(cc)

	if old := d.swap(name, e); old != nil && old.cli != e.cli {
		_ = old.cli.Close(true) // outside the registry mutex: Close may wait for a dead PLC (REQ-33)
	}
	return e, nil
}

// swap stores e under name and returns the entry it replaced.
func (d *Driver) swap(name string, e *entry) *entry {
	d.reg.mu.Lock()
	defer d.reg.mu.Unlock()
	if d.reg.devices == nil {
		d.reg.devices = map[string]*entry{}
	}
	old := d.reg.devices[name]
	d.reg.devices[name] = e
	return old
}
