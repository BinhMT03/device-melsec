// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// maxDatagram bounds one UDP message: the 16-bit length field plus the largest prefix.
const maxDatagram = 1<<16 + 64

// dial opens the connection; backoff applies to dial failures only (REQ-15, spec/05 §5).
func (c *Client) dial(dl time.Time) error {
	now := c.now()
	if now.Before(c.nextDial) {
		return &TransportError{Op: "dial", Err: ErrBackoff}
	}
	network := "tcp"
	if c.cfg.Transport == UDP {
		network = "udp"
	}
	conn, err := c.cfg.Dial(network, c.cfg.Addr, time.Until(dl))
	if err != nil {
		c.holdOff(now)
		c.log.Warnf("melsec %s: dial failed, next attempt in %s: %v", c.cfg.Addr, c.backoff, err)
		if c.cfg.OnState != nil {
			c.cfg.OnState(false, err)
		}
		return &TransportError{Op: "dial", Err: err}
	}
	c.conn = conn
	return nil
}

// holdOff blocks the next dial for the current backoff, doubled per failure up to BackoffMax (REQ-15).
func (c *Client) holdOff(now time.Time) {
	if c.backoff == 0 {
		c.backoff = c.cfg.BackoffMin
	} else {
		c.backoff = min(c.backoff*2, c.cfg.BackoffMax)
	}
	c.nextDial = now.Add(c.backoff)
}

// drop closes the connection; the next attempt dials again (spec/05 §3: a late answer must not be taken for the
// next one, and a UDP socket is re-created so late datagrams are discarded).
func (c *Client) drop() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

// exchange sends o and reads its answer on the open connection under the attempt deadline. A non-zero end code is
// returned as *EndError and keeps the connection; every transport or framing failure fails the command, with no
// resend inside it (design §2.4).
func (c *Client) exchange(o *op) error {
	req, err := c.p.encode(o)
	if err != nil {
		return err
	}
	c.trace("send", req, o.mask)
	if _, err := c.conn.Write(req); err != nil {
		c.drop()
		if isTimeout(err) {
			return &TransportError{Op: "timeout", Err: err}
		}
		return &TransportError{Op: "write", Err: err}
	}
	for {
		msg, err := c.readMsg(o)
		if err != nil {
			return c.readFailed(err)
		}
		c.trace("recv", msg, 0)
		switch err = c.p.decode(o, msg); {
		case err == nil:
			return nil
		case errors.Is(err, errStale):
			c.log.Debugf("melsec %s: dropped response with a stale serial", c.cfg.Addr) // spec/05 §4
		default:
			var ee *EndError
			if errors.As(err, &ee) {
				return err
			}
			c.drop() // the stream cannot be trusted any more
			return &TransportError{Op: "read", Err: err}
		}
	}
}

func (c *Client) readMsg(o *op) ([]byte, error) {
	if c.cfg.Transport == UDP {
		return c.readDatagram(o)
	}
	return c.readStream(o)
}

// readStream reassembles one message from the TCP stream: minPrefix bytes, then respLen, then the rest
// (REQ-03, spec/02 §6-7).
func (c *Client) readStream(o *op) ([]byte, error) {
	c.partial = false
	buf := make([]byte, c.p.minPrefix())
	n, err := io.ReadFull(c.conn, buf)
	c.partial = n > 0
	if err != nil {
		return nil, err
	}
	total, err := c.p.respLen(o, buf)
	if err != nil {
		return nil, err
	}
	if total < len(buf) {
		return nil, fmt.Errorf("response length %d is shorter than its prefix", total)
	}
	msg := make([]byte, total)
	copy(msg, buf)
	if _, err = io.ReadFull(c.conn, msg[len(buf):]); err != nil {
		return nil, err
	}
	c.partial = false
	return msg, nil
}

// readDatagram returns the next datagram whose length is the message length; others are dropped and reading
// continues until the deadline (spec/05 §3).
func (c *Client) readDatagram(o *op) ([]byte, error) {
	if c.dgram == nil {
		c.dgram = make([]byte, maxDatagram)
	}
	for {
		n, err := c.conn.Read(c.dgram)
		if err != nil {
			return nil, err
		}
		pre := c.p.minPrefix()
		if n >= pre {
			if total, err := c.p.respLen(o, c.dgram[:pre]); err == nil && total == n {
				return append([]byte(nil), c.dgram[:n]...), nil
			}
		}
		c.log.Debugf("melsec %s: dropped datagram of %d bytes", c.cfg.Addr, n)
	}
}

// readFailed maps a read error to a TransportError and applies the close rule of spec/05 §3: after a timeout the
// connection is kept only for 4E over TCP, where the late answer is dropped by serial, and only when no message
// was half read.
func (c *Client) readFailed(err error) error {
	if isTimeout(err) {
		if c.cfg.Frame != F4E || c.cfg.Transport != TCP || c.partial {
			c.drop()
		}
		return &TransportError{Op: "timeout", Err: err}
	}
	c.drop()
	return &TransportError{Op: "read", Err: err}
}

// trace logs a frame as hex at DEBUG; bytes from offset mask on are shown as ** (REQ-36, spec/05 §2).
func (c *Client) trace(dir string, b []byte, mask int) {
	if c.cfg.Log == nil {
		return
	}
	var sb strings.Builder
	for i, x := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		if mask > 0 && i >= mask {
			sb.WriteString("**")
		} else {
			fmt.Fprintf(&sb, "%02X", x)
		}
	}
	c.cfg.Log.Debugf("melsec %s %s %s", c.cfg.Addr, dir, sb.String())
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
