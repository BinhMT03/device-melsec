// SPDX-License-Identifier: Apache-2.0

// Session policy of design §2.6: remote password (spec/05 §7), identify after connect (spec/05 §5), health check
// (spec/05 §6). The client calls these under its mutex, except stop.

package client

import (
	"errors"
	"fmt"
	"time"
)

// ErrPassword marks a remote password that was not sent (fetch failed, wrong length; D-8); Classify maps it to
// CatPasswordFailure like a rejected 1630.
var ErrPassword = errors.New("melsec: remote password failure")

// modelFX3U is the 15H model code of an FX3U [FX3-ADP §7.6.3 p.90].
const modelFX3U = 0xF3

// pwLen is the remote password length per family: Q/L 4 chars, iQ-R and FX5 6-32 [SLMP §5.7 p.142-145; MC §11.3
// p.179; FX5 §13.2 p.246] (D-8).
func pwLen(f Family) (lo, hi int) {
	if f == Q || f == L {
		return 4, 4
	}
	return 6, 32
}

// sendPassword fetches the password and sends 1630 (opUnlock) or 1631 (opLock). The length is checked before
// anything is sent (D-8); no error text contains the password.
func (c *Client) sendPassword(kind OpKind) error {
	pw, err := c.cfg.Password()
	if err != nil {
		return fmt.Errorf("%w: unavailable: %w", ErrPassword, err)
	}
	if lo, hi := pwLen(c.cfg.Family); len(pw) < lo || len(pw) > hi {
		return fmt.Errorf("%w: %d chars, the PLC family needs %d-%d", ErrPassword, len(pw), lo, hi)
	}
	return c.exchange(&op{kind: kind, pw: pw})
}

// failed reports a rejected unlock as DOWN (REQ-18) and holds off the next dial, so commands arriving meanwhile do not
// each send 1630 and count towards the PLC lock-out (spec/05 §2, §7). A transport error is not a password failure.
func (c *Client) failed(err error) {
	if Classify(err) == CatTransport {
		return
	}
	c.drop()
	c.holdOff(c.now())
	if c.cfg.OnState != nil {
		c.cfg.OnState(false, err)
	}
}

// openSession runs after every successful dial, before the first request, within the attempt deadline.
func (c *Client) openSession(dl time.Time) error {
	if c.cfg.Password != nil && c.cfg.Frame != F1E { // FX3 has no remote password (spec/06 §2.1)
		if err := c.sendPassword(opUnlock); err != nil {
			c.failed(err)
			return err // the caller closes the connection; no retry (spec/05 §2)
		}
	}
	o := &op{kind: opIdentify}
	if err := c.exchange(o); err != nil {
		var ee *EndError
		if errors.As(err, &ee) { // D-5: the PLC answered, so it is up; keep the connection, state unchanged
			c.log.Warnf("melsec %s: identify refused: %v", c.cfg.Addr, err)
			return nil
		}
		return err
	}
	c.log.Infof("melsec %s: model=%s code=%04X", c.cfg.Addr, o.model.Name, o.model.Code)
	if c.cfg.Frame == F1E && o.model.Code != modelFX3U { // C-18
		c.log.Warnf("melsec %s: 15H model code %02XH is not F3H (FX3U)", c.cfg.Addr, o.model.Code)
	}
	c.silent = false
	if c.cfg.OnState != nil {
		c.cfg.OnState(true, nil)
	}
	return nil
}

// unlock is called on C201H before the command is retried once; a failed unlock is not retried.
func (c *Client) unlock(dl time.Time) error {
	if c.cfg.Password == nil {
		return errors.New("melsec: no remote password configured")
	}
	err := c.sendPassword(opUnlock)
	if err != nil {
		c.failed(err)
	}
	return err
}

// lock is called by Close(true) before the connection is closed; errors are logged only.
func (c *Client) lock(dl time.Time) {
	if c.cfg.Password == nil || c.cfg.Frame == F1E {
		return
	}
	if err := c.sendPassword(opLock); err != nil {
		c.log.Warnf("melsec %s: lock failed: %v", c.cfg.Addr, err)
	}
}

// startHealth runs from New: Identify every HealthCheck through the normal mutex, so it also notices a PLC that
// came back without a command (spec/05 §6). Close stops it.
func (c *Client) startHealth() {
	if c.cfg.HealthCheck <= 0 {
		return
	}
	c.hcQuit, c.hcDone = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(c.hcDone)
		t := time.NewTicker(c.cfg.HealthCheck)
		defer t.Stop()
		for {
			select {
			case <-c.hcQuit:
				return
			case <-t.C:
				_, _ = c.Identify() // the outcome reaches OnState and the log through the session
			}
		}
	}()
}

// stop ends the health-check goroutine; Close calls it without holding the mutex.
func (c *Client) stop() {
	if c.hcQuit == nil {
		return
	}
	c.hcOnce.Do(func() { close(c.hcQuit) })
	<-c.hcDone
}
