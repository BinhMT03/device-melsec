// SPDX-License-Identifier: Apache-2.0

// File lifecycle.go: UpdateDevice, RemoveDevice and Stop (design §3.1, WI-14).

package driver

import (
	"errors"
	"fmt"
	"reflect"
	"sync"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
)

// updateDevice implements UpdateDevice: an unchanged client config keeps the client and its connection; a changed one
// closes the old client (locking first) and builds a new one. The profile is validated again either way (D-6): an
// invalid device stays registered and the error is returned.
func (d *Driver) updateDevice(name string, protocols map[string]models.ProtocolProperties, adminState models.AdminState) error {
	d.reg.mu.Lock()
	old := d.reg.devices[name]
	d.reg.mu.Unlock()
	if old == nil {
		if err := d.addDevice(name, protocols, adminState); err != nil {
			return err
		}
		d.reg.mu.Lock()
		defer d.reg.mu.Unlock()
		if e := d.reg.devices[name]; e != nil {
			return e.invalid
		}
		return nil
	}
	cfg, err := parseProtocol(protocols)
	if err != nil {
		err = fmt.Errorf("melsec: device %s: %w", name, err)
		d.swap(name, &entry{cfg: old.cfg, cli: old.cli, invalid: err}) // entries are immutable: commands now fail
		return err
	}
	if reflect.DeepEqual(cfg, old.cfg) { // Client holds no func values before register wires them, so this compares data
		e := &entry{cfg: old.cfg, cli: old.cli, invalid: d.profileError(name, cfg)}
		d.swap(name, e)
		return e.invalid
	}
	e, err := d.register(name, protocols) // closes the old client
	if err != nil {
		return err
	}
	if e.invalid != nil {
		return e.invalid
	}
	if adminState != models.Locked {
		d.identifyAsync(name, e)
	}
	return nil
}

// removeDevice implements RemoveDevice: unregister, then lock (if a password is set) and close. Unknown is not an error.
func (d *Driver) removeDevice(name string, _ map[string]models.ProtocolProperties) error {
	d.reg.mu.Lock()
	e := d.reg.devices[name]
	delete(d.reg.devices, name)
	d.reg.mu.Unlock()
	d.stateMu.Lock()
	delete(d.lastState, name) // a re-added device reports its state again
	d.stateMu.Unlock()
	if e == nil {
		return nil
	}
	return e.cli.Close(true)
}

// stop implements Stop: Close(!force) for every client, in parallel so one dead PLC does not delay the others.
// Entries stay registered, so a second call repeats harmless closes.
func (d *Driver) stop(force bool) error {
	d.reg.mu.Lock()
	es := make([]*entry, 0, len(d.reg.devices))
	for _, e := range d.reg.devices {
		es = append(es, e)
	}
	d.reg.mu.Unlock()
	errs := make([]error, len(es))
	var wg sync.WaitGroup
	for i, e := range es {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = e.cli.Close(!force)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}
