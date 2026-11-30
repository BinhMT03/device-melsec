// SPDX-License-Identifier: Apache-2.0

// Package driver is the EdgeX ProtocolDriver for Mitsubishi PLCs (MELSEC). It is the only package that imports the SDK.
package driver

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"

	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces"
	sdkModels "github.com/edgexfoundry/device-sdk-go/v4/pkg/models"
)

var _ interfaces.ProtocolDriver = (*Driver)(nil)

// Driver implements interfaces.ProtocolDriver.
type Driver struct {
	sdk        interfaces.DeviceServiceSDK
	lc         logger.LoggingClient
	cfg        ServiceConfig
	backoffMin time.Duration
	backoffMax time.Duration
	reg        registry
	stateMu    sync.Mutex      // guards lastState (state.go)
	lastState  map[string]bool // last OperatingState sent per device
}

// New returns an uninitialised driver.
func New() *Driver { return &Driver{} }

// Initialize keeps the SDK and logger and loads and validates MelsecCustom.
func (d *Driver) Initialize(sdk interfaces.DeviceServiceSDK) error {
	d.sdk = sdk
	d.lc = sdk.LoggingClient()
	if err := sdk.LoadCustomConfig(&d.cfg, "MelsecCustom"); err != nil {
		return fmt.Errorf("unable to load 'MelsecCustom' custom configuration: %w", err)
	}
	var err error
	if d.backoffMin, d.backoffMax, err = d.cfg.MelsecCustom.Validate(); err != nil {
		return err
	}
	d.lc.Infof("MelsecCustom: %+v", d.cfg.MelsecCustom)
	return nil
}

// Start registers the devices the SDK loaded from core-metadata: the SDK calls AddDevice only for devices added while
// it runs, and refuses commands to a DOWN device, so without a client here (and its health check) a device that was
// DOWN at restart would never be identified again and would stay DOWN.
func (d *Driver) Start() error {
	for _, dev := range d.sdk.Devices() {
		d.reg.mu.Lock()
		_, ok := d.reg.devices[dev.Name]
		d.reg.mu.Unlock()
		if ok {
			continue
		}
		if err := d.addDevice(dev.Name, dev.Protocols, dev.AdminState); err != nil {
			d.lc.Errorf("%v", err)
		}
	}
	return nil
}

// Discover is not supported.
func (d *Driver) Discover() error { return errors.New("discovery not supported") }

// Stop closes every client; unless force, it locks the PLC first (REQ-19).
func (d *Driver) Stop(force bool) error { return d.stop(force) }

func (d *Driver) HandleReadCommands(name string, protocols map[string]models.ProtocolProperties, reqs []sdkModels.CommandRequest) ([]*sdkModels.CommandValue, error) {
	return d.read(name, protocols, reqs)
}

func (d *Driver) HandleWriteCommands(name string, protocols map[string]models.ProtocolProperties, reqs []sdkModels.CommandRequest, params []*sdkModels.CommandValue) error {
	return d.write(name, protocols, reqs, params)
}

func (d *Driver) AddDevice(name string, protocols map[string]models.ProtocolProperties, adminState models.AdminState) error {
	return d.addDevice(name, protocols, adminState)
}

func (d *Driver) UpdateDevice(name string, protocols map[string]models.ProtocolProperties, adminState models.AdminState) error {
	return d.updateDevice(name, protocols, adminState)
}

func (d *Driver) RemoveDevice(name string, protocols map[string]models.ProtocolProperties) error {
	return d.removeDevice(name, protocols)
}

func (d *Driver) ValidateDevice(device models.Device) error { return d.validateDevice(device) }
