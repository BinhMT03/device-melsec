// SPDX-License-Identifier: Apache-2.0

package blackbox

// Rules S-06, S-19..S-22 (design §3.3): remote password lock/unlock. Lengths come from the preset (PwLen).

import (
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

func pwStart(t *testing.T, v variant, clk *fakeClock) (*harness, string) {
	t.Helper()
	prof := preset(t, v.preset)
	pw := pwOf(prof.PwLen[0], '1')
	return start(t, v, func(o *plcsim.Options) {
		o.Password = pw
		if clk != nil {
			o.Clock = clk.Now
		}
	}), pw
}

func unlockReq(t *testing.T, v variant, pw string) []byte {
	return req(t, v.hdr(0), 0, slmp.StyleQL, slmp.RemotePassword{Lock: false, Password: pw})
}

func lockReq(t *testing.T, v variant, pw string) []byte {
	return req(t, v.hdr(0), 0, slmp.StyleQL, slmp.RemotePassword{Lock: true, Password: pw})
}

func readReq(t *testing.T, v variant) []byte {
	return req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1})
}

// S-06: remote password set and locked -> every command except 1630/1631 answers C201H (also for UDP).
func TestS06_LockedRejectsCommandsC201(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h, pw := pwStart(t, v, nil)
			tc := h.dial(t, false)
			wantEnd(t, tc.call(readReq(t, v)), 0xC201)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL, slmp.ReadTypeName{})), 0xC201)
			wantEnd(t, tc.call(req(t, v.hdr(0), 0, slmp.StyleQL,
				slmp.BatchWrite{Head: devRef(t, "D", 100), Words: []uint16{1}})), 0xC201)
			u := h.dial(t, true)
			wantEnd(t, u.call(readReq(t, v)), 0xC201)
			wantEnd(t, tc.call(unlockReq(t, v, pw)), 0)
			wantEnd(t, tc.call(readReq(t, v)), 0)
		})
	}
}

// S-19: 1630 with a wrong password, or a wrong length for the family -> C200H; the port stays locked.
func TestS19_WrongPasswordC200(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h, pw := pwStart(t, v, nil)
			tc := h.dial(t, false)
			n := h.prof.PwLen[0]
			wantEnd(t, tc.call(unlockReq(t, v, pwOf(n, '2'))), 0xC200)
			wantEnd(t, tc.call(readReq(t, v)), 0xC201)
			wantEnd(t, tc.call(unlockReq(t, v, pwOf(n-1, '1'))), 0xC200) // one character short
			wantEnd(t, tc.call(readReq(t, v)), 0xC201)
			wantEnd(t, tc.call(unlockReq(t, v, pw)), 0)
		})
	}
}

// S-20: 1631 while locked -> 0000H without checking the password; 1630 while unlocked -> 0000H, not checked.
func TestS20_LockWhileLockedUnlockWhileUnlocked(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h, pw := pwStart(t, v, nil)
			tc := h.dial(t, false)
			wrong := pwOf(h.prof.PwLen[0], '2')
			wantEnd(t, tc.call(lockReq(t, v, wrong)), 0)
			wantEnd(t, tc.call(readReq(t, v)), 0xC201) // still locked
			wantEnd(t, tc.call(unlockReq(t, v, pw)), 0)
			wantEnd(t, tc.call(unlockReq(t, v, wrong)), 0)
			wantEnd(t, tc.call(readReq(t, v)), 0) // still unlocked
		})
	}
}

// S-21: 1631 from a connection other than the unlocking one -> C204H.
func TestS21_LockFromOtherConnectionC204(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h, pw := pwStart(t, v, nil)
			owner := h.dial(t, false)
			other := h.dial(t, false)
			wantEnd(t, owner.call(unlockReq(t, v, pw)), 0)
			wantEnd(t, other.call(lockReq(t, v, pw)), 0xC204)
			wantEnd(t, other.call(readReq(t, v)), 0) // refused lock changed nothing
			wantEnd(t, owner.call(lockReq(t, v, pw)), 0)
			wantEnd(t, other.call(readReq(t, v)), 0xC201)
		})
	}
}

// S-22 (TCP): a TCP close while unlocked locks the port again. The lock is applied when the server notices the
// close, so the test polls for a short time.
func TestS22_TCPCloseWhileUnlockedLocks(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			h, pw := pwStart(t, v, nil)
			owner := h.dial(t, false)
			wantEnd(t, owner.call(unlockReq(t, v, pw)), 0)
			owner.c.Close()
			other := h.dial(t, false)
			deadline := time.Now().Add(3 * time.Second)
			for {
				r := other.call(readReq(t, v))
				if r.EndCode == 0xC201 {
					return
				}
				if time.Now().After(deadline) {
					t.Fatal("port still unlocked 3 s after the unlocking connection closed")
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

// S-22 (UDP): locked again after 10 minutes without communication (Clock injected).
func TestS22_UDPIdleTenMinutesLocks(t *testing.T) {
	for _, v := range variants(t) {
		t.Run(v.String(), func(t *testing.T) {
			clk := newFakeClock()
			h, pw := pwStart(t, v, clk)
			u := h.dial(t, true)
			wantEnd(t, u.call(unlockReq(t, v, pw)), 0)
			clk.Advance(9 * time.Minute)
			wantEnd(t, u.call(readReq(t, v)), 0) // 9 minutes since the last communication: still unlocked
			clk.Advance(10*time.Minute + time.Second)
			wantEnd(t, u.call(readReq(t, v)), 0xC201)
		})
	}
}
