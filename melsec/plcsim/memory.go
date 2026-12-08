// SPDX-License-Identifier: Apache-2.0

package plcsim

import (
	"fmt"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// mem is the storage of one device (design §3.3 memory model).
type mem struct {
	code  slmp.DeviceCode
	n     int // points
	wpp   int // words per point: 1 word devices, 2 LCN/LZ, 4 LTN/LSTN [SLMP §5.2 p.47]
	bits  []bool
	words []uint16
	base  *mem   // LTS/LTC/LSTS/LSTC: view on the status word of a long timer point
	mask  uint16 // status bit: b1 contact, b0 coil [MC §8.1 p.69]
}

// views: contact = status b1, coil = status b0 of the long timer; writable only via 1402 bit units [MC §8.1 p.69].
var views = map[string]struct {
	base string
	mask uint16
}{"LTS": {"LTN", 2}, "LTC": {"LTN", 1}, "LSTS": {"LSTN", 2}, "LSTC": {"LSTN", 1}}

func newMem(c slmp.DeviceCode, n int) *mem {
	m := &mem{code: c, n: n, wpp: 1}
	switch c.Kind {
	case slmp.KindBit:
		m.bits = make([]bool, n)
		return m
	case slmp.KindDWord:
		m.wpp = 2
	case slmp.KindLongTimer:
		m.wpp = 4
	}
	m.words = make([]uint16, n*m.wpp)
	return m
}

func (m *mem) bit(i int) bool {
	if m.base != nil {
		return m.base.words[4*i+2]&m.mask != 0
	}
	return m.bits[i]
}

func (m *mem) setBit(i int, v bool) {
	if m.base == nil {
		m.bits[i] = v
		return
	}
	w := &m.base.words[4*i+2] // SIM-CHOICE: long timer system word (4th) is stored as 0 (OQ-22 / G-F)
	if v {
		*w |= m.mask
	} else {
		*w &^= m.mask
	}
}

func (m *mem) bitSpan(head, n int) bool { return head >= 0 && n >= 0 && head+n <= m.n }

// wordSpan: word access to a bit device covers 16 points per word, head = bit 0 [SLMP §5.2 p.42-43].
func (m *mem) wordSpan(head, nw int) bool {
	if head < 0 || nw < 0 {
		return false
	}
	if m.code.Kind == slmp.KindBit {
		return head+16*nw <= m.n
	}
	return head*m.wpp+nw <= len(m.words)
}

func (m *mem) readBits(head, n int) []bool {
	out := make([]bool, n)
	for i := range out {
		out[i] = m.bit(head + i)
	}
	return out
}

func (m *mem) writeBits(head int, v []bool) {
	for i, on := range v {
		m.setBit(head+i, on)
	}
}

// readWords/writeWords: a double word is two consecutive words, low word at the lower number
// (SIM-CHOICE for integers, same as REAL [SLMP §5.2 p.42-43]; OQ-22). Callers check wordSpan first.
func (m *mem) readWords(head, nw int) []uint16 {
	out := make([]uint16, nw)
	if m.code.Kind != slmp.KindBit {
		copy(out, m.words[head*m.wpp:])
		return out
	}
	// SIM-CHOICE: bit devices in word units are served at any head, aligned or not; a multiple-of-16 rule is
	// documented only for 1E frames, not 3E/4E (OQ-21). The service rejects unaligned heads (spec/04 §5.3).
	for i := range out {
		for b := 0; b < 16; b++ {
			if m.bit(head + 16*i + b) {
				out[i] |= 1 << uint(b)
			}
		}
	}
	return out
}

func (m *mem) writeWords(head int, v []uint16) {
	if m.code.Kind != slmp.KindBit {
		copy(m.words[head*m.wpp:], v)
		return
	}
	for i, w := range v {
		for b := 0; b < 16; b++ {
			m.setBit(head+16*i+b, w>>uint(b)&1 == 1)
		}
	}
}

func (s *Sim) find(sym string) (*mem, error) {
	if dc, ok := slmp.Lookup(sym); ok {
		sym = dc.Sym // SS/SC/SN share STS/STC/STN storage (spec/04 §1)
	}
	m := s.mem[sym]
	if m == nil {
		return nil, fmt.Errorf("plcsim: device %q not in profile", sym)
	}
	return m, nil
}

// SetWords writes words at device number no (word units, as on the wire).
func (s *Sim) SetWords(sym string, no uint32, v ...uint16) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.find(sym)
	if err != nil {
		return err
	}
	if !m.wordSpan(int(no), len(v)) {
		return fmt.Errorf("plcsim: %s%d+%d words out of range", sym, no, len(v))
	}
	m.writeWords(int(no), v)
	return nil
}

// Words reads n words at device number no.
func (s *Sim) Words(sym string, no uint32, n int) ([]uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.find(sym)
	if err != nil {
		return nil, err
	}
	if !m.wordSpan(int(no), n) {
		return nil, fmt.Errorf("plcsim: %s%d+%d words out of range", sym, no, n)
	}
	return m.readWords(int(no), n), nil
}

// SetBits writes points of a bit device.
func (s *Sim) SetBits(sym string, no uint32, v ...bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.find(sym)
	if err != nil {
		return err
	}
	if m.code.Kind != slmp.KindBit || !m.bitSpan(int(no), len(v)) {
		return fmt.Errorf("plcsim: %s%d+%d bits not available", sym, no, len(v))
	}
	m.writeBits(int(no), v)
	return nil
}

// Bits reads n points of a bit device.
func (s *Sim) Bits(sym string, no uint32, n int) ([]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.find(sym)
	if err != nil {
		return nil, err
	}
	if m.code.Kind != slmp.KindBit || !m.bitSpan(int(no), n) {
		return nil, fmt.Errorf("plcsim: %s%d+%d bits not available", sym, no, n)
	}
	return m.readBits(int(no), n), nil
}
