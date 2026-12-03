// SPDX-License-Identifier: Apache-2.0

package plcsim

import (
	"errors"
	"io"
	"net"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// ListenTCP serves SLMP over TCP; addr ":0" is allowed. It returns the bound address.
func (s *Sim) ListenTCP(addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if !s.track(ln) {
		return nil, net.ErrClosed
	}
	go s.acceptLoop(ln)
	return ln.Addr(), nil
}

// track registers a listener; false (and the listener closed) after Close.
func (s *Sim) track(l interface{ Close() error }) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		l.Close()
		return false
	}
	s.lns = append(s.lns, l)
	s.wg.Add(1)
	return true
}

func (s *Sim) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	var next ConnID
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		next++
		s.mu.Lock()
		// S-26 connection beyond MaxConns: accept and close immediately. SIM-CHOICE from the QnU socket chapter
		// [QNU-Y §7.3 p.98] (OQ-31).
		if s.closed || len(s.conns) >= s.o.Profile.MaxConns {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(c, next)
	}
}

// serveConn handles requests strictly in order (S-27 pipelining, SIM-CHOICE, OQ-08).
func (s *Sim) serveConn(c net.Conn, id ConnID) {
	defer s.wg.Done()
	defer func() {
		c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		s.connClosed(id)
	}()
	for {
		var msg []byte
		var err error
		if s.o.Profile.MC1E != 0 {
			msg, err = readMsg1E(c)
		} else {
			msg, err = readMsg(c)
		}
		if err != nil {
			return
		}
		resp, act := s.handle(id, msg)
		if act == actClose {
			return
		}
		if act == actSend {
			if _, err := c.Write(resp); err != nil {
				return
			}
		}
	}
}

// readMsg reassembles one message across TCP segments: prefix, then MessageLen - PrefixLen (REQ-03, spec/02 §6).
// A prefix that cannot be framed is returned as is so that handle classifies it (S-02 / S-04).
func readMsg(r io.Reader) ([]byte, error) {
	buf := make([]byte, 2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	if buf[1] != 0 { // ASCII needs 4 characters to sniff
		buf = append(buf, 0, 0)
		if _, err := io.ReadFull(r, buf[2:]); err != nil {
			return nil, err
		}
	}
	f, c, _, err := slmp.Sniff(buf)
	if err != nil {
		return buf, nil
	}
	grow := func(n int) error {
		old := len(buf)
		buf = append(buf, make([]byte, n-old)...)
		_, err := io.ReadFull(r, buf[old:])
		return err
	}
	if err := grow(slmp.PrefixLen(f, c)); err != nil {
		return nil, err
	}
	n, err := slmp.MessageLen(buf)
	if err != nil {
		return buf, nil
	}
	return buf, grow(n)
}

// ListenUDP serves SLMP over UDP: one datagram = one message, reply to the sender.
func (s *Sim) ListenUDP(addr string) (net.Addr, error) {
	if s.o.Profile.MC1E != 0 {
		return nil, errors.New("plcsim: 1E profile serves TCP only (REQ-38)")
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	if !s.track(pc) {
		return nil, net.ErrClosed
	}
	go s.udpLoop(pc)
	return pc.LocalAddr(), nil
}

func (s *Sim) udpLoop(pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 70000)
	reply := func(pkt []byte, from net.Addr) {
		if resp, send := s.Handle(connFor(from), pkt); send {
			// a failed UDP reply (client gone, ICMP error) must not stop the loop; UDP has no delivery guarantee anyway
			_, _ = pc.WriteTo(resp, from)
		}
	}
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		if s.o.Profile.Family == slmp.IQR {
			reply(pkt, from) // S-28 iqr: requests queue in the socket [IQR-ETH §1.2 p.33]
			continue
		}
		// S-28 q/l/fx5: a request arriving while one is in progress is discarded
		// [QNU-X §5.1.3 p.59; L-ETH p.40; FX5 §6.5 p.107].
		if !s.busy.CompareAndSwap(false, true) {
			s.record(connFor(from), pkt, nil)
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			resp, send := s.Handle(connFor(from), pkt)
			// processing ends before the reply goes out, so a client answering at once is not discarded
			s.busy.Store(false)
			if send {
				_, _ = pc.WriteTo(resp, from) // UDP: a failed reply must not stop the loop
			}
		}()
	}
}

// Close stops all listeners and connections and waits for the goroutines.
func (s *Sim) Close() error {
	s.mu.Lock()
	s.closed = true
	for _, l := range s.lns {
		l.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}
