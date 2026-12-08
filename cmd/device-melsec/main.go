// SPDX-License-Identifier: Apache-2.0

// Package main is the EdgeX device service for Mitsubishi PLCs (MELSEC protocols).
package main

import (
	"github.com/BinhMT03/device-melsec"
	"github.com/BinhMT03/device-melsec/driver"
	"github.com/BinhMT03/device-melsec/pkg/startup"
)

const serviceName string = "device-melsec"

func main() {
	startup.Bootstrap(serviceName, device.Version, driver.New())
}
