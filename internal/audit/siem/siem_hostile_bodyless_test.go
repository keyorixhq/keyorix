package siem

// siem_hostile_bodyless_test.go: a 204 answer is whole and empty whatever the
// endpoint does to the body framing afterwards, so the webhook provider (any
// complete 2xx is an acknowledgement) removes the spooled event and the oracle
// must not call that a drop without delivery. Splunk and Datadog need a 200/202
// with a body, so a 204 must keep the event spooled there.

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

func TestSIEMHostileBodylessAnswerWithBodyFault(t *testing.T) {
	for _, fault := range []int{1, 2, 3} { // rst-after-headers, rst-mid-body, close-after-headers
		for _, prov := range hostileSIEMProviders {
			p := hostile.Program{Route: 0, Occ: 1, Status: 4, Fault: fault} // status 4 = 204
			h := runSIEMHostile(prov, p, nil)
			if vs := h.Evaluate(); len(vs) != 0 {
				t.Errorf("%s fault=%d: oracle reported violations on a whole 204 answer: %v", prov, fault, vs)
			}
			h.Close()
		}
	}
}
