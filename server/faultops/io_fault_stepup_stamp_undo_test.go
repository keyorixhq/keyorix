package faultops

import (
	"strings"
	"testing"
)

// TestIOFaultStepUpCommitAckLost_RefusedStepUpLeavesNoStamp is the named
// regression for the committed FuzzIOFaultOperations input
// testdata/fuzz/FuzzIOFaultOperations/stepup-commit-ack-lost-stamp-undo: the
// acknowledgement of the COMMIT of the step-up's grant-and-stamp transaction is
// lost, so the step-up is refused like a wrong code although its write landed.
// The undo must consume the grant AND clear the session stamp: oracle (d)
// reported Session as differing from both the pre-fault and the reference state
// while the stamp stayed behind.
func TestIOFaultStepUpCommitAckLost_RefusedStepUpLeavesNoStamp(t *testing.T) {
	ref, w, pool := newIOFaultTestWorlds(t)
	const op = "REST POST /api/v1/auth/mfa/stepup"
	data := ioSeed(op, ioCommitAckLost, 3)
	if data == nil {
		t.Fatalf("op %s is not in opCatalog", op)
	}
	out, findings, notEval := runIOCase(t, ref, w, pool, data, nil)
	if notEval != "" {
		t.Fatalf("not evaluated: %s", notEval)
	}
	if !out.fired || !strings.HasPrefix(out.attr.sql, "COMMIT") {
		t.Fatalf("the fault must land on the step-up transaction's COMMIT; fired=%v stmt=%q", out.fired, out.attr.sql)
	}
	if out.success {
		t.Fatal("a step-up whose commit acknowledgement was lost must be refused")
	}
	for _, f := range findings {
		t.Error(f)
	}
}
