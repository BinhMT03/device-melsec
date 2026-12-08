// SPDX-License-Identifier: Apache-2.0

// Package client is the MELSEC client: one connection per PLC, 3E/4E frames through melsec/slmp and the 1E frame
// through melsec/mc1e. It is SDK-free (stdlib + the two codecs) so melsec/ can be split out. Design:
// docs/design/driver.md §2.
package client

import (
	"net"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// Frame is the message frame (spec/02 §2, §7).
type Frame uint8

// Frames.
const (
	F3E Frame = iota
	F4E
	F1E
)

// Transport is TCP or UDP (spec/05 §3).
type Transport uint8

// Transports.
const (
	TCP Transport = iota
	UDP
)

// Family is the PLC family (spec/06 §2.1); FX3 speaks the 1E frame (REQ-38).
type Family uint8

// Families.
const (
	IQR Family = iota
	Q
	L
	FX5
	FX3
)

// Logger is satisfied by the EdgeX SDK LoggingClient.
type Logger interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// Config is the connection setting of one client (design §2.1).
type Config struct {
	Addr        string                   // host:port
	Transport   Transport                //
	Frame       Frame                    //
	Family      Family                   //
	Code        slmp.DataCode            // F1E: Binary only
	Style       slmp.Style               // F1E: unused
	Route       slmp.Route               // F1E: unused (PC No. is mc1e.OwnPC)
	Timer       uint16                   // monitoring timer, x 250 ms (spec/02 §5)
	Timeout     time.Duration            // per attempt, covers dial + session + request (design §2.4)
	Retries     int                      // 0-5 (spec/06 §2.1)
	BackoffMin  time.Duration            // dial backoff start, also the transient retry wait (spec/06 §2.2)
	BackoffMax  time.Duration            // dial backoff ceiling
	Password    func() (string, error)   // nil = no remote password; called on every unlock, never logged (REQ-34)
	HealthCheck time.Duration            // 0 = off (spec/05 §6)
	Log         Logger                   // nil = silent
	OnState     func(up bool, err error) // reachability transitions (design §2.6)
	// Dial nil = net.DialTimeout; L1 tests fake it.
	Dial func(network, addr string, timeout time.Duration) (net.Conn, error)
}

// Ref is a device symbol and its numeric device number, already converted from the device's base.
type Ref struct {
	Sym string
	No  uint32
}

// Model is the 0101 / 15H answer: 15H has Name "" and Code = the model byte.
type Model struct {
	Name string
	Code uint16
}

// OpKind names a client operation for Check and MaxPoints; the unexported kinds are wire-only (session, identify).
type OpKind uint8

// Operations.
const (
	OpReadBits OpKind = iota
	OpReadWords
	OpReadDWord
	OpWriteBits
	OpWriteWords
	OpWriteDWord
	opIdentify // 0101 / 15H
	opUnlock   // 1630
	opLock     // 1631
)

func (k OpKind) String() string {
	return [...]string{"read bits", "read words", "read dword", "write bits", "write words", "write dword",
		"identify", "unlock", "lock"}[k]
}

// withDefaults fills the values whose zero would spin or never time out.
func (c Config) withDefaults() Config {
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second // spec/05 §3
	}
	if c.BackoffMin <= 0 {
		c.BackoffMin = time.Second // spec/05 §5
	}
	if c.BackoffMax < c.BackoffMin {
		c.BackoffMax = max(30*time.Second, c.BackoffMin)
	}
	return c
}
