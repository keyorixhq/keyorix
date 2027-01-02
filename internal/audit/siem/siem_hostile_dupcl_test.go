package siem

// siem_hostile_dupcl_test.go: the dup-cl frame (two conflicting Content-Length
// headers) is answered by the shared hostile harness, not by a SIEM-local
// correction: internal/fuzzutil/hostile records it as an incomplete exchange on
// every status and encoding label (HOSTILE-DUPCL-1). These tests drive real
// exchanges, so they go red when that shared verdict is reverted.

import (
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

// TestSIEMHostileDupCLIsIncompleteInTheSharedHarness replays dup-cl on a kept
// status, a 204 and a 503 with identity, gzip and br labels. For each: the
// harness records the first exchange as incomplete, a plain net/http client
// fails it, the oracle does not count it delivered, no provider removes event 1
// and the fuzz oracles report nothing.
func TestSIEMHostileDupCLIsIncompleteInTheSharedHarness(t *testing.T) {
	for _, st := range []int{0, 4, 18} { // kept, 204, 503 (hostile.Program status indices)
		for _, enc := range []int{0, 1, 4} { // none, gzip, br-label
			p := hostile.Program{Route: 48, Occ: 0, Status: st, Enc: enc, Frame: hostileFrameDupCL}
			ph := hostile.New(hostile.Config{Routes: siemHostileRoutes(ProviderWebhook), Program: p, RequestCeiling: 1})
			status, n, perr := probeHostileOnce(ph)
			ph.Close()
			if perr == nil {
				t.Errorf("%s: a plain net/http client read dup-cl (status=%d body=%d)", p, status, n)
			}
			for _, prov := range hostileSIEMProviders {
				kept, served := replayHostileSpool(t, prov, p)
				if len(served) == 0 {
					t.Fatalf("%s %s: no exchange served", prov, p)
				}
				if s := served[0]; !s.Active || s.Complete {
					t.Errorf("%s %s: first exchange %+v, want active and incomplete from the shared harness", prov, p, s)
				}
				if hostileSIEMDelivered(served[0], p) {
					t.Errorf("%s %s: oracle counts dup-cl as delivered", prov, p)
				}
				if !slices.Contains(kept, 1) {
					t.Errorf("%s %s: event 1 left the spool (kept %v)", prov, p, kept)
				}
				h := runSIEMHostile(prov, p, nil)
				if vs := h.Evaluate(); len(vs) != 0 {
					t.Errorf("%s %s: violations: %v", prov, p, vs)
				}
				h.Close()
			}
		}
	}
}
