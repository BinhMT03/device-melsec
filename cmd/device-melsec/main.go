// SPDX-License-Identifier: Apache-2.0

// Package main is the EdgeX device service for Mitsubishi PLCs (MELSEC protocols).
package main

import (
	"github.com/edgexfoundry/device-sdk-go/v4"
	"github.com/edgexfoundry/device-sdk-go/v4/driver"
	"github.com/edgexfoundry/device-sdk-go/v4/pkg/startup"
)

const serviceName string = "device-melsec"

func main() {
	startup.Bootstrap(serviceName, device.Version, driver.New())
}
