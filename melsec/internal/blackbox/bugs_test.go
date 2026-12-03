// SPDX-License-Identifier: Apache-2.0

package blackbox

// Regression tests for simulator bugs found by black-box testing.

import (
	"testing"
	"time"

	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// Regression (S-28): busy used to be cleared after the reply was written, so a client answering at once could be
// discarded as "request in progress" although nothing was in progress (found: 2 of 2000 lost on q, 1 of 2000 on fx5).
func TestS28SequentialUDPNotDiscarded(t *testing.T) {
	for _, p := range []string{"q", "l", "fx5"} {
		t.Run(p, func(t *testing.T) {
			v := variant{p, slmp.Binary, slmp.Frame3E}
			h := start(t, v)
			c := h.dial(t, true)
			c.to = 300 * time.Millisecond
			rd := req(t, v.hdr(0), 0, slmp.StyleQL, slmp.BatchRead{Head: devRef(t, "D", 100), Points: 1})
			lost := 0
			const n = 5000
			for i := 0; i < n; i++ {
				if _, err := c.do(rd); err != nil {
					lost++
				}
			}
			if lost > 0 {
				t.Errorf("%d of %d sequential UDP requests got no reply (S-28: none was in progress)", lost, n)
			}
		})
	}
}
