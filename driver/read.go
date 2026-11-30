// SPDX-License-Identifier: Apache-2.0

// File read.go: HandleReadCommands (docs/design/driver.md §3.4).

package driver

import (
	"fmt"
	"strings"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
	sdkModels "github.com/edgexfoundry/device-sdk-go/v4/pkg/models"
)

// read implements HandleReadCommands (design §3.4): the first error fails the call. Word-unit reads of one device
// symbol within MaxGap words are merged into one ReadWords per batch (REQ-13, spec/06 §2.2); bit and dword reads
// are one client call each. Results are in request order.
func (d *Driver) read(name string, protocols map[string]models.ProtocolProperties, reqs []sdkModels.CommandRequest) ([]*sdkModels.CommandValue, error) {
	e, err := d.lookup(name, protocols)
	if err != nil {
		return nil, err
	}
	if e.invalid != nil { // D-6
		return nil, e.invalid
	}
	fail := func(i int, err error) error {
		return fmt.Errorf("melsec: resource %s: %s", reqs[i].DeviceResourceName, strings.TrimPrefix(err.Error(), "melsec: "))
	}
	out := make([]*sdkModels.CommandValue, len(reqs))
	pts := make([]point, len(reqs))
	var spans []client.Span
	var idx []int // spans[k] is request idx[k]
	for i, req := range reqs {
		r := models.DeviceResource{Name: req.DeviceResourceName, Attributes: req.Attributes,
			Properties: models.ResourceProperties{ValueType: req.Type, ReadWrite: "R"}}
		p, n, err := validateResource(e.cfg.Client, r)
		if err != nil {
			return nil, fail(i, err)
		}
		pts[i] = p
		// Word devices only: a word access to a bit device counts 16 device numbers per word, and FX3 CN200+ is 32-bit.
		if p.Device.Kind != client.Word || (e.cfg.Client.Frame == client.F1E && p.Ref.Sym == "CN" && p.Ref.No >= 200) {
			if out[i], err = readOne(e, req); err != nil {
				return nil, fail(i, err)
			}
			continue
		}
		spans, idx = append(spans, client.Span{Ref: p.Ref, N: n}), append(idx, i)
	}
	limit := func(s client.Span) int { return client.ReadLimit(e.cfg.Client, s.Ref) }
	for _, b := range client.Merge(spans, d.cfg.MelsecCustom.MaxGap, limit) {
		w, err := e.cli.ReadWords(b.Span.Ref, b.Span.N)
		if err == nil && len(w) != b.Span.N {
			err = fmt.Errorf("PLC returned %d words, want %d", len(w), b.Span.N)
		}
		if err != nil {
			return nil, fail(idx[b.Members[0]], err)
		}
		for _, m := range b.Members {
			i, s := idx[m], spans[m]
			off := int(s.Ref.No - b.Span.Ref.No)
			if out[i], err = sdkModels.NewCommandValue(reqs[i].DeviceResourceName, reqs[i].Type,
				decodeWords(reqs[i].Type, w[off:off+s.N], pts[i].Bit)); err != nil {
				return nil, fail(i, err)
			}
		}
	}
	return out, nil
}

// readOne validates the request like a profile resource (the registry skips that when the profile was not cached),
// then reads and decodes it.
func readOne(e *entry, req sdkModels.CommandRequest) (*sdkModels.CommandValue, error) {
	r := models.DeviceResource{Name: req.DeviceResourceName, Attributes: req.Attributes,
		Properties: models.ResourceProperties{ValueType: req.Type, ReadWrite: "R"}}
	p, n, err := validateResource(e.cfg.Client, r)
	if err != nil {
		return nil, err
	}
	var v any
	switch {
	case p.Device.Kind == client.DWord: // Int32/Uint32 on LTN/LSTN/LCN/LZ: one point (0403 / 1402)
		dw, err := e.cli.ReadDWord(p.Ref)
		if err != nil {
			return nil, err
		}
		v = decodeDWord(req.Type, dw)
	case strings.HasPrefix(req.Type, "Bool") && p.Bit < 0: // Bool/BoolArray on a bit device
		b, err := e.cli.ReadBits(p.Ref, n)
		if err != nil {
			return nil, err
		}
		if len(b) != n {
			return nil, fmt.Errorf("PLC returned %d points, want %d", len(b), n)
		}
		v = decodeBits(req.Type, b)
	default: // word units (also Bool+bit and word access to a bit device)
		w, err := e.cli.ReadWords(p.Ref, n)
		if err != nil {
			return nil, err
		}
		if len(w) != n {
			return nil, fmt.Errorf("PLC returned %d words, want %d", len(w), n)
		}
		v = decodeWords(req.Type, w, p.Bit)
	}
	return sdkModels.NewCommandValue(req.DeviceResourceName, req.Type, v)
}
