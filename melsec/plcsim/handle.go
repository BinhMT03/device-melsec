// SPDX-License-Identifier: Apache-2.0

package plcsim

import (
	"errors"
	"hash/fnv"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// ConnID identifies a connection for the password rules (S-21, S-22). UDP senders carry udpConn.
type ConnID uint64

const (
	udpConn ConnID = 1 << 63
	udpIdle        = 10 * time.Minute // [QNU-Y §10.3 p.169; FX5 §13.2 p.248; MC §11.3 p.179]
	maxLog         = 10000            // shortcut: Log keeps the newest 10000 exchanges so a long-running binary does not grow
)

type action uint8

const (
	actSend  action = iota
	actNone         // nothing is sent
	actClose        // close the TCP connection / drop the UDP datagram
)

// Exchange is one logged request/response pair; Resp is nil when nothing was sent.
type Exchange struct {
	Conn      ConnID
	Req, Resp []byte
}

// Options configure a Sim.
type Options struct {
	Profile     Profile
	Code        slmp.DataCode    // per port, as the PLC parameter [IQR-ETH §2.2 p.322-323]
	Password    string           // "" = remote password disabled
	Clock       func() time.Time // injectable; default time.Now
	OnRequest   func(r slmp.Request) Fault
	OnRequest1E func(r mc1e.Request) Fault // fx3 profile; runs after decoding, before the rules
}

// Sim is one simulated PLC; memory and password state are shared by all connections, like one CPU.
type Sim struct {
	o   Options
	mem map[string]*mem

	mu            sync.Mutex // guards everything below and serialises Handle's rule execution
	inRun, online bool
	locked        bool
	owner         ConnID // connection that unlocked
	last          time.Time
	log           []Exchange
	closed        bool
	lns           []interface{ Close() error }
	conns         map[net.Conn]struct{}
	wg            sync.WaitGroup
	busy          atomic.Bool // S-28
}

func New(o Options) *Sim {
	if o.Clock == nil {
		o.Clock = time.Now
	}
	s := &Sim{o: o, mem: map[string]*mem{}, locked: o.Password != "", conns: map[net.Conn]struct{}{}}
	for sym, n := range o.Profile.Devices {
		if dc, ok := slmp.Lookup(sym); ok && views[dc.Sym].base == "" {
			s.mem[dc.Sym] = newMem(dc, n)
		}
	}
	for sym, n := range o.Profile.Devices {
		if v, ok := views[sym]; ok {
			dc, _ := slmp.Lookup(sym)
			m := newMem(dc, n)
			if b := s.mem[v.base]; b != nil {
				m.base, m.mask, m.n, m.bits = b, v.mask, b.n, nil
			}
			s.mem[sym] = m
		}
	}
	return s
}

// SetRun sets RUN/STOP and the online-change setting (S-18).
func (s *Sim) SetRun(run bool, onlineChange bool) {
	s.mu.Lock()
	s.inRun, s.online = run, onlineChange
	s.mu.Unlock()
}

// Log returns a copy of the recorded exchanges.
func (s *Sim) Log() []Exchange {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Exchange(nil), s.log...)
}

func (s *Sim) record(conn ConnID, req, resp []byte) {
	s.mu.Lock()
	if len(s.log) >= maxLog {
		s.log = s.log[1:]
	}
	s.log = append(s.log, Exchange{conn, append([]byte(nil), req...), append([]byte(nil), resp...)})
	s.mu.Unlock()
}

// connClosed: a TCP close while unlocked locks the port again (S-22) [QNU-Y §10.3 p.169; FX5 §13.2 p.248].
func (s *Sim) connClosed(id ConnID) {
	s.mu.Lock()
	if s.o.Password != "" && !s.locked && s.owner == id {
		s.locked = true
	}
	s.mu.Unlock()
}

// Handle is the transport-free core: one complete request message in, the reply (if any) out.
func (s *Sim) Handle(conn ConnID, req []byte) (resp []byte, send bool) {
	resp, act := s.handle(conn, req)
	return resp, act == actSend
}

func (s *Sim) errResp(req slmp.Request, end uint16) []byte {
	return slmp.EncodeErrorResponse(req, end, slmp.OwnStation, nil) // S-25 [SLMP §4.2 p.29]
}

func (s *Sim) handle(conn ConnID, raw []byte) (resp []byte, act action) {
	if s.o.Profile.MC1E != 0 {
		return s.handle1E(conn, raw)
	}
	defer func() {
		if act != actSend {
			resp = nil
		}
		s.record(conn, raw, resp)
	}()
	f, c, _, err := slmp.Sniff(raw)
	if err != nil {
		return nil, actClose // S-02 unknown subheader: TCP close, UDP drop (OQ-02, REQ-04, gap G-C)
	}
	if c != s.o.Code {
		return nil, actNone // S-01 data code differs from the port: no response [QNU-Y §5.1.4 p.63-64; FX5 §47.1 p.840]; iQ-R/L SIM-CHOICE
	}
	if !hasFrame(s.o.Profile.Frames, f) {
		return nil, actClose // S-02 4E to a profile without 4E (OQ-02)
	}
	req, err := slmp.DecodeRequest(raw)
	if err != nil {
		var de *slmp.DecodeError
		errors.As(err, &de)
		r := slmp.Request{Header: slmp.Header{Frame: f, Code: c, Serial: serialOf(raw, f, c)}}
		switch {
		case de == nil || de.Kind == slmp.KindSubheader:
			return nil, actClose // S-02 (response subheader, 4E fixed field != 0)
		case de.Kind == slmp.KindHex:
			return s.errResp(r, slmp.EndNotHex), actSend // S-04 [IQR-ETH §3.5 p.453]
		}
		// S-03 length field != bytes present [IQR-ETH §3.5 p.454]. SIM-CHOICE: command/subcommand echo is 0
		// because they could not be decoded (OQ-07).
		return s.errResp(r, slmp.EndLength), actSend
	}
	if s.o.OnRequest != nil {
		if r, a, done := s.applyFault(req, s.o.OnRequest(req)); done {
			return r, a
		}
	}
	data, end := s.execute(conn, req)
	if end != 0 {
		return s.errResp(req, end), actSend
	}
	return slmp.EncodeResponse(req.Header, data), actSend
}

func hasFrame(l []slmp.Frame, f slmp.Frame) bool {
	for _, x := range l {
		if x == f {
			return true
		}
	}
	return false
}

// serialOf extracts the 4E serial without a full decode so that even a malformed request gets it echoed (S-24).
func serialOf(b []byte, f slmp.Frame, c slmp.DataCode) uint16 {
	switch {
	case f != slmp.Frame4E:
	case c == slmp.Binary && len(b) >= 4:
		return uint16(b[2]) | uint16(b[3])<<8
	case c == slmp.ASCII && len(b) >= 8:
		v, _ := strconv.ParseUint(string(b[4:8]), 16, 16)
		return uint16(v)
	}
	return 0
}

func connFor(addr net.Addr) ConnID {
	h := fnv.New64a()
	h.Write([]byte(addr.String()))
	return udpConn | ConnID(h.Sum64()>>1)
}

// execute runs the rule chain S-05..S-22 under the Sim lock; the first failing check answers [MC §5.3 p.44].
func (s *Sim) execute(conn ConnID, req slmp.Request) ([]byte, uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.o.Clock()
	// S-22 UDP: locked again after 10 min without communication [QNU-Y §10.3 p.169; FX5 §13.2 p.248; MC §11.3 p.179].
	if s.o.Password != "" && !s.locked && s.owner&udpConn != 0 && now.Sub(s.last) >= udpIdle {
		s.locked = true
	}
	s.last = now
	if req.Route != slmp.OwnStation {
		// S-05 built-in ports cannot route [SLMP §2.3 p.11-13]; code C05FH by text [IQR-ETH §3.5 p.454] (SIM-CHOICE)
		return nil, slmp.EndDestination
	}
	// 1631 is exempt: Lock while already locked is a no-op [SLMP §5.7 p.142], handled as S-20 below.
	if s.locked && req.Command != 0x1630 && req.Command != 0x1631 {
		return nil, slmp.EndLocked // S-06 [MC §11.3 p.179; IQR-ETH §3.5 p.458; QNU-Y §5.1.4 p.64]
	}
	body, style, err := slmp.ParseBody(req)
	if err != nil {
		var de *slmp.DecodeError
		if errors.As(err, &de) {
			switch de.Kind {
			case slmp.KindCommand:
				return nil, slmp.EndCommand // S-07 [IQR-ETH §3.5 p.453]
			case slmp.KindDevice:
				// S-08 unknown device code (also an IQR-only code under a 0000/0001 subcommand).
				// SIM-CHOICE: C05CH "request data incorrect" (gap G-F).
				return nil, slmp.EndRequestData
			case slmp.KindHex:
				return nil, slmp.EndNotHex // S-04
			}
		}
		return nil, slmp.EndLength // S-03 body not consumed exactly [IQR-ETH §3.5 p.454]
	}
	ok := false
	for _, st := range s.o.Profile.Styles {
		ok = ok || st == style
	}
	if !ok {
		// S-07 style not in profile. SIM-CHOICE: per-family rejection of 0002/0003 (OQ-14).
		return nil, slmp.EndCommand
	}
	c := req.Code
	lim := slmp.LimitsFor(s.o.Profile.Family, style, c)
	switch b := body.(type) {
	case slmp.BatchRead:
		return s.batchRead(b, lim, c)
	case slmp.BatchWrite:
		return s.batchWrite(b, lim)
	case slmp.RandomRead:
		return s.randomRead(b, lim, c)
	case slmp.RandomWriteBits:
		return s.randomWriteBits(b, lim)
	case slmp.RandomWriteWords:
		return s.randomWriteWords(b, lim)
	case slmp.ReadTypeName:
		return slmp.AppendTypeName(nil, s.o.Profile.Type, c), 0 // S-29 [SLMP p.139-141]
	case slmp.RemotePassword:
		return nil, s.password(conn, b)
	}
	return nil, slmp.EndCommand
}

// S-10 devices excluded per command [SLMP §5.2 p.47, 51, 55]; code C05BH is a SIM-CHOICE (gap G-F).
var (
	excl0401 = map[string]bool{"LTS": true, "LTC": true, "LSTS": true, "LSTC": true, "LZ": true}
	excl1401 = map[string]bool{"LTS": true, "LTC": true, "LTN": true, "LSTS": true, "LSTC": true, "LSTN": true, "LZ": true}
	excl0403 = map[string]bool{"LTS": true, "LTC": true, "LSTS": true, "LSTC": true, "LCS": true, "LCC": true}
	// S-11 iQ-R: these bit devices refused in 0403 / 1402 word units [IQR-CPU §34.4 p.542]
	noWordAccess = map[string]bool{"TS": true, "TC": true, "STS": true, "STC": true, "CS": true, "CC": true}
)

// device applies S-09 (not in profile) and S-10 (excluded for the command).
func (s *Sim) device(r slmp.DeviceRef, excl map[string]bool) (*mem, uint16) {
	m := s.mem[r.Dev.Sym]
	switch {
	case m == nil:
		return nil, slmp.EndDeviceNo // S-09 SIM-CHOICE; text "device not supported" [IQR-CPU §34.4 p.542] (gap G-F)
	case excl[r.Dev.Sym]:
		return nil, slmp.EndDeviceWrite // S-10 (C05BH SIM-CHOICE, gap G-F)
	}
	return m, 0
}

// wordDevice adds S-11 for word-unit random access.
func (s *Sim) wordDevice(r slmp.DeviceRef, excl map[string]bool) (*mem, uint16) {
	m, end := s.device(r, excl)
	if end == 0 && s.o.Profile.Family == slmp.IQR && noWordAccess[r.Dev.Sym] {
		return nil, slmp.EndDeviceMod // S-11 [IQR-CPU §34.4 p.542]
	}
	return m, end
}

// writeGate is S-18: 1401/1402 while RUN with online change disabled.
func (s *Sim) writeGate() uint16 {
	if s.inRun && !s.online {
		return s.o.Profile.RunWriteEnd // S-18 (code per profile, OQ-24)
	}
	return 0
}

func (s *Sim) batchRead(b slmp.BatchRead, lim slmp.Limits, c slmp.DataCode) ([]byte, uint16) {
	m, end := s.device(b.Head, excl0401)
	if end != 0 {
		return nil, end
	}
	n, head := int(b.Points), int(b.Head.No)
	if b.Bits {
		switch {
		case m.code.Kind != slmp.KindBit:
			return nil, slmp.EndRequestData // S-12 bit units on a word device (SIM-CHOICE, gap G-F)
		case n == 0 || n > lim.ReadBits:
			return nil, slmp.EndBitPoints // S-14 [IQR-ETH §3.5 p.453]
		case !m.bitSpan(head, n):
			return nil, slmp.EndAddress // S-17 [IQR-ETH §3.5 p.453]
		}
		return slmp.AppendBits(nil, m.readBits(head, n), c), 0
	}
	switch {
	case n == 0 || n > lim.ReadWords: // S-13 (0 is a SIM-CHOICE); the long timer/counter limits equal ReadWords/4 and /2
		return nil, slmp.EndWordPoints
	case m.code.Kind == slmp.KindLongTimer && n%4 != 0:
		return nil, slmp.EndWordPoints // S-16 [SLMP §5.2 p.47]; code SIM-CHOICE (gap G-F)
	case !m.wordSpan(head, n):
		return nil, slmp.EndAddress // S-17
	}
	return slmp.AppendWords(nil, m.readWords(head, n), c), 0
}

func (s *Sim) batchWrite(b slmp.BatchWrite, lim slmp.Limits) ([]byte, uint16) {
	m, end := s.device(b.Head, excl1401)
	if end != 0 {
		return nil, end
	}
	head := int(b.Head.No)
	if b.Bits {
		n := len(b.BitVals)
		switch {
		case m.code.Kind != slmp.KindBit:
			return nil, slmp.EndRequestData // S-12
		case n == 0 || n > lim.WriteBits:
			return nil, slmp.EndBitPoints // S-14
		case !m.bitSpan(head, n):
			return nil, slmp.EndAddress // S-17
		}
		if end := s.writeGate(); end != 0 {
			return nil, end
		}
		m.writeBits(head, b.BitVals)
		return nil, 0
	}
	n := len(b.Words)
	switch {
	case n == 0 || n > lim.WriteWords:
		return nil, slmp.EndWordPoints // S-13
	case m.code.Kind == slmp.KindDWord && n%2 != 0:
		return nil, slmp.EndWordPoints // S-13 LCN write not in 2-word units [SLMP §5.2 p.51]
	case !m.wordSpan(head, n):
		return nil, slmp.EndAddress // S-17
	}
	if end := s.writeGate(); end != 0 {
		return nil, end
	}
	m.writeWords(head, b.Words)
	return nil, 0
}

// appendDWord: binary = low word first (two words); ASCII = 8 hex chars, upper digit first, as the codec's
// ParseRandomRead reads it [SLMP §5.2 p.55, 57-58].
func appendDWord(dst []byte, w []uint16, c slmp.DataCode) []byte {
	if c == slmp.ASCII {
		return slmp.AppendWords(dst, []uint16{w[1], w[0]}, c)
	}
	return slmp.AppendWords(dst, w, c)
}

func (s *Sim) randomRead(b slmp.RandomRead, lim slmp.Limits, c slmp.DataCode) ([]byte, uint16) {
	refs := append(append([]slmp.DeviceRef(nil), b.Words...), b.DWords...)
	ms := make([]*mem, len(refs))
	for i, r := range refs {
		m, end := s.wordDevice(r, excl0403)
		if end != 0 {
			return nil, end
		}
		ms[i] = m
	}
	if len(refs) == 0 || len(refs) > lim.RandomRead {
		return nil, slmp.EndRandomWords // S-15 (0 is a SIM-CHOICE) [IQR-ETH §3.5 p.453]
	}
	var out []byte
	for i, r := range refs {
		nw := 1
		if i >= len(b.Words) {
			nw = 2
		}
		if !ms[i].wordSpan(int(r.No), nw) {
			return nil, slmp.EndAddress // S-17
		}
		if nw == 1 {
			out = slmp.AppendWords(out, ms[i].readWords(int(r.No), 1), c)
		} else {
			out = appendDWord(out, ms[i].readWords(int(r.No), 2), c)
		}
	}
	return out, 0
}

func (s *Sim) randomWriteBits(b slmp.RandomWriteBits, lim slmp.Limits) ([]byte, uint16) {
	ms := make([]*mem, len(b.Points))
	for i, p := range b.Points {
		m, end := s.device(p.Dev, nil)
		switch {
		case end != 0:
			return nil, end
		case m.code.Kind != slmp.KindBit:
			return nil, slmp.EndRequestData // S-12
		}
		ms[i] = m
	}
	if len(ms) == 0 || len(ms) > lim.RandomWriteBits {
		return nil, slmp.EndRandomBits // S-15 (0 is a SIM-CHOICE) [IQR-ETH §3.5 p.453]
	}
	for i, p := range b.Points {
		if !ms[i].bitSpan(int(p.Dev.No), 1) {
			return nil, slmp.EndAddress // S-17
		}
	}
	if end := s.writeGate(); end != 0 {
		return nil, end
	}
	for i, p := range b.Points {
		ms[i].setBit(int(p.Dev.No), p.On)
	}
	return nil, 0
}

func (s *Sim) randomWriteWords(b slmp.RandomWriteWords, lim slmp.Limits) ([]byte, uint16) {
	refs := make([]slmp.DeviceRef, 0, len(b.Words)+len(b.DWords))
	for _, p := range b.Words {
		refs = append(refs, p.Dev)
	}
	for _, p := range b.DWords {
		refs = append(refs, p.Dev)
	}
	ms := make([]*mem, len(refs))
	for i, r := range refs {
		m, end := s.wordDevice(r, nil)
		if end != 0 {
			return nil, end
		}
		ms[i] = m
	}
	cost := len(b.Words)*lim.RandomWriteWordW + len(b.DWords)*lim.RandomWriteDWordW
	if len(refs) == 0 || cost > lim.RandomWriteWordCost {
		return nil, slmp.EndRandomWords // S-15 (0 is a SIM-CHOICE)
	}
	for i, r := range refs {
		nw := 1
		if i >= len(b.Words) {
			nw = 2
		}
		if !ms[i].wordSpan(int(r.No), nw) {
			return nil, slmp.EndAddress // S-17
		}
	}
	if end := s.writeGate(); end != 0 {
		return nil, end
	}
	for i, p := range b.Words {
		ms[i].writeWords(int(p.Dev.No), []uint16{p.Val})
	}
	for i, p := range b.DWords {
		ms[len(b.Words)+i].writeWords(int(p.Dev.No), []uint16{uint16(p.Val), uint16(p.Val >> 16)}) //nolint:gosec // G115: low word is an intended truncation, the shifted value fits 16 bits
	}
	return nil, 0
}

// password implements 1630 (unlock) / 1631 (lock) [SLMP §5.7 p.142-146].
func (s *Sim) password(conn ConnID, b slmp.RemotePassword) uint16 {
	pw, lim := s.o.Password, s.o.Profile.PwLen
	switch {
	case pw == "":
		return 0 // SIM-CHOICE: no remote password configured, nothing to lock or unlock (OQ-24 / G-B)
	case b.Lock == s.locked:
		return 0 // S-20: 1630 when unlocked / 1631 when locked keep the state, password not checked [SLMP §5.7 p.142, 144].
	case b.Lock && conn != s.owner:
		return slmp.EndOtherDevice // S-21 [IQR-ETH §3.5 p.459]
	case b.Password != pw, !b.Lock && (len(b.Password) < lim[0] || len(b.Password) > lim[1]):
		// S-19 wrong password [IQR-ETH §3.5 p.458]. SIM-CHOICE: wrong length and a wrong password on 1631 also
		// answer C200H; iQ-R/FX5 lockout codes C810H-C816H not modelled (G-B).
		return slmp.EndPassword
	}
	s.locked, s.owner = b.Lock, conn
	return 0
}
