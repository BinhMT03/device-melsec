// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"net"
	"sync"
	"time"
)

// classify is a variable so L1 tests can drive the retry loop independently of the category table (WI-12).
var classify = Classify

type nopLog struct{}

func (nopLog) Debugf(string, ...any) {}
func (nopLog) Infof(string, ...any)  {}
func (nopLog) Warnf(string, ...any)  {}
func (nopLog) Errorf(string, ...any) {}

// Client talks to one PLC over one connection. Every operation takes the mutex, so one request is outstanding at a
// time for every frame (spec/05 §4-5, design §2.4).
type Client struct {
	cfg Config
	log Logger
	p   proto
	now func() time.Time // dial backoff clock; tests replace it

	mu       sync.Mutex
	conn     net.Conn
	partial  bool          // a message was half read when the last read failed
	dgram    []byte        // UDP receive buffer
	backoff  time.Duration // current dial backoff, 0 after a successful session
	nextDial time.Time     // no dial before this instant (REQ-15)
	silent   bool          // DOWN was reported for a PLC that accepted the connection but did not answer (WI-25)

	hcQuit, hcDone chan struct{} // health-check goroutine (session.go), nil when HealthCheck is 0
	hcOnce         sync.Once
}

// New creates a client; it does no I/O and connects on the first operation (spec/05 §5).
func New(cfg Config) *Client {
	cfg = cfg.withDefaults()
	if cfg.Dial == nil {
		cfg.Dial = net.DialTimeout
	}
	c := &Client{cfg: cfg, log: nopLog{}, now: time.Now}
	if cfg.Log != nil {
		c.log = cfg.Log
	}
	c.p = newProto(&c.cfg)
	c.startHealth()
	return c
}

// ReadBits reads n bits (0401 bit units / 00H).
func (c *Client) ReadBits(r Ref, n int) ([]bool, error) {
	o := &op{kind: OpReadBits, ref: r, n: n}
	err := c.exec(o)
	return o.bits, err
}

// ReadWords reads n words (0401 word units / 01H); a bit device gives 16 points per word.
func (c *Client) ReadWords(r Ref, n int) ([]uint16, error) {
	o := &op{kind: OpReadWords, ref: r, n: n}
	err := c.exec(o)
	return o.words, err
}

// ReadDWord reads one dword point (0403): LTN, LSTN, LCN, LZ; 3E/4E only.
func (c *Client) ReadDWord(r Ref) (uint32, error) {
	o := &op{kind: OpReadDWord, ref: r, n: 1}
	err := c.exec(o)
	return o.dword, err
}

// WriteBits writes bits (1401 bit units / 02H).
func (c *Client) WriteBits(r Ref, v []bool) error {
	return c.exec(&op{kind: OpWriteBits, ref: r, n: len(v), bits: v})
}

// WriteWords writes words (1401 word units / 03H).
func (c *Client) WriteWords(r Ref, v []uint16) error {
	return c.exec(&op{kind: OpWriteWords, ref: r, n: len(v), words: v})
}

// WriteDWord writes one dword point (1402); 3E/4E only.
func (c *Client) WriteDWord(r Ref, v uint32) error {
	return c.exec(&op{kind: OpWriteDWord, ref: r, n: 1, dword: v})
}

// Identify reads the model: 0101 on 3E/4E, 15H on 1E. Wire level only; the session policy is session.go's.
func (c *Client) Identify() (Model, error) {
	o := &op{kind: opIdentify}
	err := c.do(o)
	return o.model, err
}

// Close closes the connection; with lock it first sends 1631 if the client unlocked the PLC (REQ-19).
func (c *Client) Close(lock bool) error {
	c.stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	if lock {
		dl := time.Now().Add(c.cfg.Timeout)
		_ = c.conn.SetDeadline(dl) // a failing conn fails the lock write; Close still closes
		c.lock(dl)
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

// exec validates a data operation against the codec limits, then runs it.
func (c *Client) exec(o *op) error {
	if err := c.p.check(o.kind, o.ref, o.n); err != nil {
		return err
	}
	return c.do(o)
}

func (c *Client) do(o *op) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.run(o)
}

// run is the attempt loop of design §2.5. Retries apply to the categories named there; a transport error is never
// resent inside a command (design §2.4, D-3).
func (c *Client) run(o *op) error {
	unlocked := false
	for try := 0; ; try++ {
		err := c.attempt(o)
		if err == nil {
			return nil
		}
		switch classify(err) {
		case CatTransient: // D-4: wait BackoffMin doubled per retry
			if try < c.cfg.Retries {
				time.Sleep(c.cfg.BackoffMin << try)
				continue
			}
		case CatPLCTimeout: // retry once; a second C05EH/60H gets a hint
			if try == 0 && c.cfg.Retries >= 1 {
				continue
			}
			c.log.Warnf("melsec %s: PLC timed out again; consider raising MonitoringTimer", c.cfg.Addr)
		case CatLocked: // C201H: unlock, then retry once
			if !unlocked && c.conn != nil {
				unlocked = true
				dl := time.Now().Add(c.cfg.Timeout)
				_ = c.conn.SetDeadline(dl)
				if c.unlock(dl) == nil {
					continue
				}
			}
		}
		return err
	}
}

// attempt is one try under one deadline shared by dial, session and request (D-3, REQ-33).
func (c *Client) attempt(o *op) error {
	dl := time.Now().Add(c.cfg.Timeout)
	if c.conn == nil {
		if err := c.dial(dl); err != nil {
			return err
		}
		_ = c.conn.SetDeadline(dl) // a failing conn fails the session write
		if err := c.openSession(dl); err != nil {
			c.reach(err)
			c.drop()
			return err
		}
		c.backoff = 0 // reset after a successful session (spec/05 §5)
	}
	_ = c.conn.SetDeadline(dl)
	err := c.exchange(o)
	c.reach(err)
	return err
}

// reach applies design §2.6 (WI-25): a transport failure after a successful dial (the PLC accepts the connection but
// does not answer) reports DOWN; the next answered exchange reports UP again. End codes are answers, so they change
// nothing; dial failures report DOWN in dial.
func (c *Client) reach(err error) {
	if c.cfg.OnState == nil {
		return
	}
	var te *TransportError
	switch {
	case errors.As(err, &te):
		c.silent = true
		c.cfg.OnState(false, err)
	case err == nil && c.silent:
		c.silent = false
		c.cfg.OnState(true, nil)
	}
}
