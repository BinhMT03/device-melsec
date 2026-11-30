// SPDX-License-Identifier: Apache-2.0

// File validate.go: owned by WI-09 (docs/design/driver.md §6); validateDevice glue fixed before WI-08/WI-09 split.

package driver

import (
	"errors"
	"fmt"
	"strings"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/slmp"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
)

// validateDevice is the SDK ValidateDevice hook: protocol properties (WI-08), then every resource of the
// device's profile for its family when the profile is cached (design §3.1, spec/04 §5.3).
func (d *Driver) validateDevice(dev models.Device) error {
	cfg, err := parseProtocol(dev.Protocols)
	if err != nil {
		return fmt.Errorf("melsec: device %s: %w", dev.Name, err)
	}
	profile, err := d.sdk.GetProfileByName(dev.ProfileName)
	if err != nil {
		return nil // profile not cached yet: AddDevice validates it (design §3.1)
	}
	if err := validateProfile(cfg.Client, profile); err != nil {
		return fmt.Errorf("melsec: device %s: %w", dev.Name, err)
	}
	return nil
}

// symbols is a set of device symbols.
func symSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// Device availability per family, transcribed from spec/04 §4 (3E/4E) and §7.1 (FX3).
var (
	commonDevices = "X Y M L F B D W SM SD SB SW Z R TS TC TN STS STC STN CS CC CN S"
	familyDevices = map[client.Family]map[string]bool{
		client.Q:   symSet(commonDevices + " V DX DY ZR"),
		client.L:   symSet(commonDevices + " V DX DY ZR"),
		client.IQR: symSet(commonDevices + " V DX DY ZR LTS LTC LTN LSTS LSTC LSTN LCS LCC LCN LZ RD"),
		client.FX5: symSet(commonDevices + " LCS LCC LCN LZ"), // LCS/LCC/LCN/LZ are listed, v1 rejects them (OQ-15)
		client.FX3: symSet("X Y M S TS TN CS CN D R"),
	}
	longTimerBits = symSet("LTS LTC LSTS LSTC")
	iqfLong       = symSet("LCS LCC LCN LZ")
	wide64        = symSet("Int64 Uint64 Float64")
	wordsPerElem  = map[string]int{"Int16": 1, "Uint16": 1, "Int32": 2, "Uint32": 2, "Float32": 2} // words per element, spec/04 §5.1
)

// validateProfile checks every resource of the profile against spec/04 §5.3 and §7.4 for the family, frame and
// subcommand style in cfg (design §3.3). Every failing resource is reported, joined with errors.Join.
func validateProfile(cfg client.Config, profile models.DeviceProfile) error {
	var errs []error
	for _, r := range profile.DeviceResources {
		if _, _, err := validateResource(cfg, r); err != nil {
			errs = append(errs, fmt.Errorf("melsec: resource %s: %s", r.Name, strings.TrimPrefix(err.Error(), "melsec: ")))
		}
	}
	return errors.Join(errs...)
}

// validateResource applies the rules of spec/04 §5.3 and §7.4 to one resource and returns the parsed point and
// the wire point count (see points).
func validateResource(cfg client.Config, r models.DeviceResource) (point, int, error) {
	vt := r.Properties.ValueType
	// unknown device; address not valid in the device's base (spec/04 §5.3, §7.2)
	p, err := parseAttributes(cfg.Frame, r.Attributes, vt, r.Properties.ReadWrite)
	if err != nil {
		return p, 0, err
	}
	sym, rd, wr := p.Device.Sym, strings.Contains(p.ReadWrite, "R"), strings.Contains(p.ReadWrite, "W")
	switch {
	case !familyDevices[cfg.Family][sym]: // spec/04 §4, §7.1 ("No other device is listed, so v1 rejects them for FX3")
		return p, 0, fmt.Errorf("device %s is not available on this PLC family", sym)
	case longTimerBits[sym]: // spec/04 §5.3: LTS/LTC/LSTS/LSTC not exposed in v1
		return p, 0, fmt.Errorf("device %s is not supported in v1 (word 3 of an LTN/LSTN read holds coil and contact)", sym)
	case cfg.Family == client.FX5 && iqfLong[sym]: // OQ-15
		return p, 0, fmt.Errorf("device %s on iQ-F is not supported in v1 (OQ-15)", sym)
	case cfg.Family == client.FX5 && (sym == "X" || sym == "Y"): // WI-19, OQ-11
		return p, 0, fmt.Errorf("device %s on iQ-F is not supported in v1 (OQ-11, spec/04 §5.3)", sym)
	case p.Device.IQROnly && cfg.Style != slmp.StyleIQR: // spec/03 §1
		return p, 0, fmt.Errorf("device %s needs Subcommand iqr", sym)
	case sym == "ZR" && cfg.Code == slmp.ASCII: // OQ-41
		return p, 0, errors.New("ZR with DataCode ascii is not supported in v1 (OQ-41)")
	case sym == "S" && wr && cfg.Frame != client.F1E: // spec/04 §1 (S is read only), §5.3
		return p, 0, errors.New("device S is read only")
	case wide64[strings.TrimSuffix(vt, "Array")]: // WI-02, OQ-22
		return p, 0, fmt.Errorf("value type %s is not supported in v1 (OQ-22)", vt)
	}
	n, err := p.points(cfg)
	if err != nil {
		return p, 0, err
	}
	if cfg.Family == client.FX3 {
		if err := p.checkFX3(); err != nil {
			return p, 0, err
		}
	}
	// Wire operation per spec/04 §5.1; client.Check applies the point limits (spec/03 §4, §6) and, for 1E, the
	// request rules of spec/04 §7.4 (segments, CN200+ even count, bit-device alignment). Writes to devices
	// excluded for 1401/1402 cannot occur: long timers and LZ are only reached through the dword operations.
	ops := [2][3]client.OpKind{{client.OpReadBits, client.OpReadWords, client.OpReadDWord},
		{client.OpWriteBits, client.OpWriteWords, client.OpWriteDWord}}
	col := 1
	if p.Device.Kind == client.DWord {
		col = 2
	} else if strings.HasPrefix(vt, "Bool") && p.Bit < 0 {
		col = 0
	}
	for i, on := range [2]bool{rd, wr} {
		if on {
			if err := client.Check(cfg, ops[i][col], p.Ref, n); err != nil {
				return p, 0, err
			}
		}
	}
	return p, n, nil
}

// points checks the value type against the device (spec/04 §5.1 mapping, §5.3) and returns the wire point count
// (design §3.4): bits for bit units, words for word units, 1 for a dword device.
func (p point) points(cfg client.Config) (int, error) {
	base, array := strings.TrimSuffix(p.ValueType, "Array"), strings.HasSuffix(p.ValueType, "Array")
	k, w := p.Device.Kind, wordsPerElem[base]
	if (array || base == "String") && p.Length < 1 {
		return 0, fmt.Errorf("value type %s needs attribute length >= 1", p.ValueType)
	}
	n := 1
	if array {
		n = p.Length
	}
	if p.Bit >= 0 && (base != "Bool" || array || k != client.Word) {
		return 0, errors.New("attribute bit needs value type Bool on a word device")
	}
	switch {
	case base == "Bool" && p.Bit >= 0:
		if p.Bit > 15 {
			return 0, fmt.Errorf("attribute bit %d is outside 0-15", p.Bit)
		}
		if strings.Contains(p.ReadWrite, "W") { // spec/04 §5.1: bit-in-word is read-only in v1
			return 0, errors.New("value type Bool with attribute bit must have readWrite R")
		}
		return 1, nil
	case base == "Bool" && k == client.Word:
		return 0, errors.New("value type Bool on a word device needs attribute bit")
	case base == "Bool" && k == client.Bit:
		return n, nil
	case base == "String" && k == client.Word:
		return p.Length, nil
	case w > 0 && k == client.DWord: // Int32/Uint32, one point (0403/1402)
		if (base == "Int32" || base == "Uint32") && !array {
			return 1, nil
		}
	case w == 1 && k == client.Bit: // word access to a bit device
		if cfg.Frame != client.F1E && p.Ref.No%16 != 0 { // 1E: mc1e.Check (WI-03, OQ-21)
			return 0, fmt.Errorf("word access to bit device %s%d needs a head that is a multiple of 16 (WI-03, OQ-21)", p.Device.Sym, p.Ref.No)
		}
		return n, nil
	case w > 0 && k == client.Word:
		return n * w, nil
	}
	return 0, fmt.Errorf("value type %s is not allowed on device %s", p.ValueType, p.Device.Sym)
}

// checkFX3 applies the FX3 resource rules of spec/04 §7.4 that concern the value type or access, not the request.
func (p point) checkFX3() error {
	base := strings.TrimSuffix(p.ValueType, "Array")
	if p.Device.Sym == "CN" && p.Ref.No >= 200 && base != "Int32" && base != "Uint32" { // [FX3-ADP §7.5.5 p.80; §7.5.6 p.84]
		return errors.New("CN200 and above are 32-bit counters: value type must be Int32 or Uint32")
	}
	if (p.Device.Sym == "M" || p.Device.Sym == "D") && p.Ref.No >= 8000 && p.ReadWrite != "R" { // [FX3-ADP §7.5.1 p.71]
		return fmt.Errorf("%s%d is in the special range 8000-8511: readWrite must be R", p.Device.Sym, p.Ref.No)
	}
	return nil
}
