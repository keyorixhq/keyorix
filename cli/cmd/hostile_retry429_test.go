package cmd

import (
	"fmt"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

// hostileStatus429 is the index of 429 in the hostile status table (Program.Status counts
// from 1). TestAuditExportHostile429ThenOK fails when the table moves and this stops being 429.
const hostileStatus429 = 15

// hostileRetry429 adapts a hostile harness configuration to the CLI's transport retry
// (CLI-RETRY-429-1, cli/internal/apiclient/retry.go): every command here goes through it, so a
// program that answers 429 makes the CLI wait and send the same request again, up to 3 times,
// 1s, 2s and 4s apart (each plus up to a quarter jitter, at most 8.75s in all).
// Without this the oracles read that documented behaviour as findings: the extra sends exceed
// the request ceiling (O8), the waits exceed the hang limit (O2), and the refused exchange
// counts as a consumed page (O5). The bounds stay finite, just at what the retry allows.
// For any other program the arguments come back unchanged and retries is false.
// retries is for hostile.Config.Retries (a success is judged on the last exchange); the audit
// export judge does not use it, it models the resend itself (aeRun.resent429).
func hostileRetry429(p hostile.Program, ceiling int, callTimeout time.Duration) (int, time.Duration, bool) {
	if p.Status != hostileStatus429 {
		return ceiling, callTimeout, false
	}
	return ceiling * 4, max(callTimeout, 8*time.Second), true
}

// TestHostileRetry429Siblings runs the two other hostile CLI targets that go through the
// transport retry against a 429 program, so that the same adaptation is pinned there as in the
// audit export target: one 429 then a good answer (Occ 0), and 429 on every request (Occ 1), which
// the command gives up on after the third retry.
func TestHostileRetry429Siblings(t *testing.T) {
	for _, occ := range []int{0, 1} {
		p := hostile.Program{Occ: occ, Status: hostileStatus429}
		t.Run(fmt.Sprintf("compliance-force/occ=%d", occ), func(t *testing.T) {
			h := runForceHostile(t, p, forceHostileKnown)
			defer h.Close()
			if vs := h.Evaluate(); len(vs) != 0 {
				t.Fatalf("a 429 retry was judged a violation: %v", vs)
			}
		})
	}
	for cmdIndex := range 3 {
		for _, occ := range []int{0, 1} {
			if occ == 1 && cmdIndex != hostileMTCmdIssue {
				continue // the give-up path is the same for all three commands; one is enough (7s)
			}
			t.Run(fmt.Sprintf("machine-token/cmd=%d/occ=%d", cmdIndex, occ), func(t *testing.T) {
				r := runMachineTokenHostile(t, cmdIndex, hostile.Program{Occ: occ, Status: hostileStatus429})
				defer r.h.Close()
				if occ == 1 && r.cmdErr == nil {
					t.Fatal("the command succeeded although every answer was a 429")
				}
				if vs := r.h.Evaluate(); len(vs) != 0 {
					t.Fatalf("a 429 retry was judged a violation: %v", vs)
				}
			})
		}
	}
}
