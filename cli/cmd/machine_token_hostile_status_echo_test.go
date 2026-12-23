package cmd

// machine_token_hostile_status_echo_test.go pins the shape behind a former O7
// false positive in FuzzMachineTokenHostileServer: a non-2xx answer whose JSON
// `message` is the canary. The CLI prints that message by contract
// (INV-CLI-http-status-error-carries-server-message), so the harness must not
// call it a leak. Built by hand, not from a recorded input.

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

func TestMachineTokenHostileRevokeStatusMessageIsNotALeak(t *testing.T) {
	// revoke answers 401 and its `message` (node 2 of 3) becomes the canary.
	p := hostile.Program{Route: 4, Occ: 1, Status: 11, Ops: []hostile.Op{{Code: 12, A: 2}}}
	r := runMachineTokenHostile(t, hostileMTCmdRevoke, p)
	defer r.h.Close()
	if r.cmdErr == nil || !strings.Contains(r.cmdErr.Error(), "(HTTP 401)") {
		t.Fatalf("revoke must fail on the 401, got %v", r.cmdErr)
	}
	if !strings.Contains(r.cmdErr.Error(), hostile.Canary) {
		t.Fatalf("the shape no longer exercises the echo: the CLI error does not carry the server message: %v", r.cmdErr)
	}
	r.h.Finish(t.Fatalf)
}
