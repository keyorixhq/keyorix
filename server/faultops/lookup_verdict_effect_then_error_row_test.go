package faultops

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestLookupVerdictViolation_EffectThenErrorUsesTheKindErrorRow pins that oracle
// (h) judges KindEffectThenError like KindError when it looks up a reviewed
// oracleAByDesignErrors row (verdictAnswerByDesign): the lookup returned its error
// either way, so the decision a KindError row records covers the run. The
// /auth/refresh GetUser row names KindError only and pins no
// wrongCredentialResponse, so it excuses the tuple alone; GetUser is a judged
// lookup method, so a miss is a finding (not a vacuous "".)
func TestLookupVerdictViolation_EffectThenErrorUsesTheKindErrorRow(t *testing.T) {
	const (
		op     = "REST POST /auth/refresh"
		unauth = "HTTP 401: {\"code\":401,\"error\":\"Unauthorized\",\"message\":\"Invalid or expired token\"}\n"
	)
	in := func(op string, nth int) oracleInput {
		return oracleInput{op: op, method: "GetUser", kind: faultstorage.KindEffectThenError, nth: nth,
			result: opResult{Success: false, Detail: unauth}}
	}
	if !isLookupFaultMethod("GetUser") || !isVerdictShapedAnswer(in(op, 1).result) {
		t.Fatal("premise: GetUser must be a judged lookup method and the answer verdict-shaped, or this test is vacuous")
	}
	if msg := lookupVerdictViolation(in(op, 1)); msg != "" {
		t.Fatalf("effect-then-error on the reviewed (op, method, nth) must use the KindError row: %s", msg)
	}
	if msg := lookupVerdictViolation(in(op, 2)); msg == "" {
		t.Fatal("effect-then-error on an nth the reviewed row does not name must still be a finding")
	}
	if msg := lookupVerdictViolation(in("REST POST /api/v1/secrets/", 1)); msg == "" {
		t.Fatal("effect-then-error on an op without a reviewed row must still be a finding")
	}
}
