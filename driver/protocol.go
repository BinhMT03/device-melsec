// SPDX-License-Identifier: Apache-2.0

// File protocol.go: owned by WI-08 (docs/design/driver.md §6).

package driver

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/slmp"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
)

// protocolName is the key of the device's protocol properties (design §3.2).
const protocolName = "melsec"

// deviceConfig is the parsed "melsec" protocol section of one device (design §3.2).
// Contract between WI-08 (fills it) and WI-09 (reads Client.Family/Frame/Style/Code for validation).
type deviceConfig struct {
	Client         client.Config // Password, Log, OnState and Dial are set by the registry, not by parsing
	PasswordSecret string        // RemotePasswordSecretName; empty = none
	Warnings       []string      // accepted but suspect settings; the caller logs them at WARN
}

var families = map[string]client.Family{"iQ-R": client.IQR, "Q": client.Q, "L": client.L, "iQ-F": client.FX5, "FX3": client.FX3}

// modules lists the Module values per family (spec/06 §2.1); families absent here take no module.
var modules = map[string][]string{"Q": {"QnUDE", "QnUDV", "QJ71E71"}, "L": {"LCPU", "LJ71E71"}}

// need4E names the Module values that serve 4E (spec/06 §2.1 WI-01 table).
var need4E = map[string][]string{"Q": {"QJ71E71", "QnUDV"}, "L": {"LJ71E71"}}

// parseProtocol parses and validates the "melsec" protocol properties (design §3.2, spec/06 §2.1).
func parseProtocol(protocols map[string]models.ProtocolProperties) (deviceConfig, error) {
	var cfg deviceConfig
	props, ok := protocols[protocolName]
	if !ok {
		return cfg, fmt.Errorf("melsec: protocol %q missing from the device", protocolName)
	}
	get := func(k string) string {
		v, ok := props[k]
		if !ok || v == nil {
			return ""
		}
		if f, ok := v.(float64); ok && f == float64(int64(f)) {
			return strconv.FormatInt(int64(f), 10) // YAML/JSON numbers
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
	bad := func(k, reason string) error { return fmt.Errorf("melsec: %s=%s %s", k, get(k), reason) }
	// num parses property k as an integer in [0, max]; absent = def.
	num := func(k string, def, max int) (int, error) {
		s := get(k)
		if s == "" {
			return def, nil
		}
		base := 10 // decimal, or hex with 0x; no octal "010", 0b, 0o or "1_000"
		if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
			s, base = h, 16
		}
		pv, err := strconv.ParseUint(s, base, 31)
		if err != nil {
			return 0, bad(k, "is not a whole number")
		}
		v := int(pv)
		if v > max {
			return 0, bad(k, fmt.Sprintf("is out of range 0-%d", max))
		}
		return v, nil
	}

	c := &cfg.Client
	host := get("Address")
	if host == "" {
		return cfg, bad("Address", "is required")
	}
	if get("Port") == "" {
		return cfg, bad("Port", "is required")
	}
	port, err := num("Port", 0, 65535)
	if err != nil {
		return cfg, err
	}
	if port == 0 {
		return cfg, bad("Port", "is out of range 1-65535")
	}
	c.Addr = fmt.Sprintf("%s:%d", host, port)
	if strings.Contains(host, ":") {
		c.Addr = fmt.Sprintf("[%s]:%d", host, port)
	}

	famName := get("Family")
	if famName == "" {
		return cfg, bad("Family", "is required")
	}
	fam, ok := families[famName]
	if !ok {
		return cfg, bad("Family", "is not one of iQ-R, Q, L, iQ-F, FX3")
	}
	c.Family = fam
	fx3 := fam == client.FX3

	switch get("Transport") {
	case "", "tcp":
		c.Transport = client.TCP
	case "udp":
		c.Transport = client.UDP
	default:
		return cfg, bad("Transport", "is not one of tcp, udp")
	}
	switch get("DataCode") {
	case "", "binary":
		c.Code = slmp.Binary
	case "ascii":
		c.Code = slmp.ASCII
	default:
		return cfg, bad("DataCode", "is not one of binary, ascii")
	}

	module := get("Module")
	if module != "" && !slices.Contains(modules[famName], module) {
		if len(modules[famName]) == 0 {
			return cfg, bad("Module", "must be empty for Family="+famName)
		}
		return cfg, bad("Module", "is not one of "+strings.Join(modules[famName], ", ")+" for Family="+famName)
	}

	switch get("Frame") {
	case "":
		c.Frame = client.F3E
		if fx3 {
			c.Frame = client.F1E
		}
	case "3E":
		c.Frame = client.F3E
	case "4E":
		c.Frame = client.F4E
	case "1E":
		c.Frame = client.F1E
	default:
		return cfg, bad("Frame", "is not one of 3E, 4E, 1E")
	}
	switch {
	case c.Frame == client.F1E && !fx3:
		return cfg, fmt.Errorf("melsec: Frame=1E not served by Family=%s (1E is FX3 only)", famName)
	case fx3 && c.Frame != client.F1E:
		return cfg, fmt.Errorf("melsec: Frame=%s not served by Family=FX3 (FX3 speaks 1E only)", get("Frame"))
	case c.Frame == client.F4E && fam == client.FX5:
		return cfg, fmt.Errorf("melsec: Frame=4E not served by Family=iQ-F (the FX5 SLMP server serves 3E/1E only)")
	case c.Frame == client.F4E && (fam == client.Q || fam == client.L) && !slices.Contains(need4E[famName], module):
		return cfg, fmt.Errorf("melsec: Frame=4E not served by Family=%s Module=%s (needs Module=%s)", famName, module, strings.Join(need4E[famName], " or "))
	case c.Frame == client.F4E && fam == client.IQR:
		cfg.Warnings = append(cfg.Warnings, "Frame=4E on Family=iQ-R: NEEDS-HW-TEST (OQ-02)")
	}

	switch get("Subcommand") {
	case "":
		if fam == client.IQR {
			c.Style = slmp.StyleIQR
		}
	case "ql":
	case "iqr":
		if fam != client.IQR {
			return cfg, bad("Subcommand", "needs Family=iQ-R (got Family="+famName+")")
		}
		c.Style = slmp.StyleIQR
	default:
		return cfg, bad("Subcommand", "is not one of ql, iqr")
	}

	var r [4]int
	for i, p := range []struct {
		k        string
		def, max int
	}{{"NetworkNo", 0, 255}, {"StationNo", 255, 255}, {"ModuleIO", 0x03FF, 0xFFFF}, {"MultidropNo", 0, 255}} {
		if r[i], err = num(p.k, p.def, p.max); err != nil {
			return cfg, err
		}
	}
	c.Route = slmp.Route{Network: uint8(r[0] & 0xFF), Station: uint8(r[1] & 0xFF), ModuleIO: uint16(r[2] & 0xFFFF), Multidrop: uint8(r[3] & 0xFF)}

	defTimer := 16
	if fam == client.FX5 {
		defTimer = 0
	}
	timer, err := num("MonitoringTimer", defTimer, 65535)
	if err != nil {
		return cfg, err
	}
	c.Timer = uint16(timer & 0xFFFF)
	ms, err := num("Timeout", 5000, 1<<30)
	if err != nil {
		return cfg, err
	}
	c.Timeout = time.Duration(ms) * time.Millisecond
	if timer != 0 && c.Timeout <= time.Duration(timer)*250*time.Millisecond {
		return cfg, fmt.Errorf("melsec: Timeout=%d must exceed MonitoringTimer=%d x 250 ms", ms, timer)
	}
	retries, err := num("Retries", 1, 5)
	if err != nil {
		return cfg, err
	}
	c.Retries = retries
	if s := get("HealthCheckInterval"); s != "" {
		hc, err := time.ParseDuration(s)
		if err != nil || hc < 0 {
			return cfg, bad("HealthCheckInterval", "is not a non-negative Go duration (e.g. 30s; 0 = off)")
		}
		c.HealthCheck = hc
	}
	cfg.PasswordSecret = get("RemotePasswordSecretName")

	if fx3 { // D-2: 1E, tcp, binary only; no routing, no remote password
		for _, k := range []string{"Subcommand", "Module", "RemotePasswordSecretName"} {
			if get(k) != "" {
				return cfg, bad(k, "is not supported by Family=FX3")
			}
		}
		if c.Transport != client.TCP {
			return cfg, bad("Transport", "is not supported by Family=FX3 (tcp only)")
		}
		if c.Code != slmp.Binary {
			return cfg, bad("DataCode", "is not supported by Family=FX3 (binary only)")
		}
		if c.Route != (slmp.Route{Station: 255, ModuleIO: 0x03FF}) {
			return cfg, fmt.Errorf("melsec: NetworkNo/StationNo/ModuleIO/MultidropNo are not supported by Family=FX3 (no routing, PC No. FFH)")
		}
	}
	return cfg, nil
}
