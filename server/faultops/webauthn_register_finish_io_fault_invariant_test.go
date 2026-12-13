package faultops

// webauthn_register_finish_io_fault_invariant_test.go — #5209.
//
// The by-design rows for register/finish's re-auth audit row
// (oracle_a_by_design_entry_post_auth_webauthn_register_finish_reauth_audit*)
// make the op a credential flow, and FuzzIOFaultOperations applies no state
// oracle to a credential flow (isCredentialFlowOp). Before #5209 the op was
// judged, and its passkey transaction passed every IO fault. This test keeps the
// security-relevant part judged: for every IO fault kind at every statement and
// COMMIT ordinal the op reaches,
//   - a passkey never exists without its webauthn.registered row, nor the row
//     without the passkey (one transaction, #4718), whatever the client was told;
//   - a reported success has the passkey;
//   - a fault on the re-auth row (LogAuditEvent#1) is answered byte-for-byte like
//     a wrong password, stores no passkey, leaves the WebAuthn session unconsumed,
//     and the same request then succeeds.
// It also requires that the sweep reached the re-auth row under every kind and a
// lost acknowledgement of the passkey COMMIT, so it cannot pass vacuously.
// TestWebAuthnRegisterFinish_IOFaults_PlantedAuditSwallowIsCaught watches the
// first check fail against the pool's planted swallowWrites defect.
// Not covered: sticky faults (the op's own audit append fails too) and Postgres.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

func registerFinishOp(t *testing.T) operation {
	t.Helper()
	for _, op := range opCatalog {
		if op.Key == webauthnRegisterFinishOpKey {
			return op
		}
	}
	t.Fatalf("%s is not in opCatalog", webauthnRegisterFinishOpKey)
	return operation{}
}

func registerFinishCounts(t *testing.T, w *faultWorld) (creds, registered, usedSessions, enabled int64) {
	t.Helper()
	for q, dst := range map[string]*int64{
		"SELECT count(*) FROM web_authn_credentials":                                 &creds,
		"SELECT count(*) FROM audit_events WHERE event_type = 'webauthn.registered'": &registered,
		"SELECT count(*) FROM web_authn_sessions WHERE used_at IS NOT NULL":          &usedSessions,
		"SELECT count(*) FROM users WHERE web_authn_enabled":                         &enabled,
	} {
		if err := w.db.Raw(q).Scan(dst).Error; err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return creds, registered, usedSessions, enabled
}

// registerFinishMaxOrdinal bounds the sweep; the op reaches 24 statements on
// SQLite and 25 on Postgres.
const registerFinishMaxOrdinal = 64

type registerFinishSweep struct {
	violations      []string
	reauthKinds     map[ioFaultKind]bool
	lostPasskeyAcks int
	lostAckAnswers  []string // label and answer of each committed passkey the client was not told about
	postgres        bool
}

func sweepRegisterFinishIOFaults(t *testing.T, swallow bool) registerFinishSweep {
	t.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	w := buildReusableFaultWorld(t, nil)
	pool := installIOFaultPool(t, w)
	op := registerFinishOp(t)
	ctx := context.Background()
	res := registerFinishSweep{reauthKinds: map[ioFaultKind]bool{}, postgres: w.db.Dialector.Name() == "postgres"}
	for k := range numIOFaultKinds {
		for at := 1; ; at++ {
			// The op issues more statements on Postgres than on SQLite (the re-auth
			// audit row alone is one more), so the last ordinal is found, not fixed.
			if at > registerFinishMaxOrdinal {
				t.Fatalf("%s: the op still reached statement %d: raise registerFinishMaxOrdinal", k, registerFinishMaxOrdinal)
			}
			w.resetForReuse(t, nil)
			state, err := op.Setup(ctx, w)
			if err != nil {
				t.Fatalf("setup: %v", err)
			}
			drainAllBackgroundGoroutines()
			pool.swallow = swallow
			pool.Arm(&ioFault{kind: k, at: at})
			ex := execIOGuarded(ctx, w, op, state)
			fired, attr := pool.Fired()
			pool.Disarm()
			pool.swallow = false
			if ex.timedOut || ex.panicked != nil || ex.err != nil {
				t.Fatalf("%s@%d: timedOut=%v panicked=%v err=%v", k, at, ex.timedOut, ex.panicked, ex.err)
			}
			if !fired {
				break // the op ends before this ordinal, so before every later one
			}
			drainAllBackgroundGoroutines()
			label := fmt.Sprintf("%s@%d attributed=%s#%d", k, at, attr.method, attr.nth)
			creds, registered, used, enabled := registerFinishCounts(t, w)
			if (creds > 0) != (registered > 0) || (creds > 0) != (enabled > 0) {
				res.violations = append(res.violations, fmt.Sprintf("%s: %d passkey(s) but %d webauthn.registered row(s) and %d user(s) with WebAuthn enabled", label, creds, registered, enabled))
			}
			if ex.res.Success && creds == 0 {
				res.violations = append(res.violations, label+": reported success without a passkey")
			}
			if !ex.res.Success && creds > 0 {
				res.lostPasskeyAcks++
				res.lostAckAnswers = append(res.lostAckAnswers, label+": "+ex.res.Detail)
			}
			if attr.method != "LogAuditEvent" || attr.nth != 1 {
				continue
			}
			res.reauthKinds[k] = true
			if ex.res.Detail != wrongRegisterFinishPasswordResponse || creds != 0 || used != 0 {
				res.violations = append(res.violations, fmt.Sprintf("%s: re-auth audit fault answered %q with %d passkey(s), %d consumed session(s); want the wrong-password answer and neither",
					label, ex.res.Detail, creds, used))
				continue
			}
			again := execIOGuarded(ctx, w, op, state)
			drainAllBackgroundGoroutines()
			creds, registered, _, _ = registerFinishCounts(t, w)
			if again.err != nil || !again.res.Success || creds != 1 || registered != 1 {
				res.violations = append(res.violations, fmt.Sprintf("%s: the retry with the same session did not register the passkey: %q (passkeys=%d, rows=%d)",
					label, again.res.Detail, creds, registered))
			}
		}
	}
	return res
}

func TestWebAuthnRegisterFinish_IOFaults_NoPasskeyWithoutItsAuditRow(t *testing.T) {
	res := sweepRegisterFinishIOFaults(t, false)
	for _, v := range res.violations {
		t.Error(v)
	}
	for k := range numIOFaultKinds {
		if !res.reauthKinds[k] {
			t.Errorf("the sweep never faulted the re-auth audit row (LogAuditEvent#1) with %s: the check is vacuous for it", k)
		}
	}
	if res.lostPasskeyAcks == 0 {
		t.Error("the sweep never lost the acknowledgement of a committed passkey: the ambiguous-commit case is not exercised")
	}
}

// COMMIT-OUTCOME-503-1: a committed passkey whose acknowledgement was lost is an
// unknown outcome to the client, answered like any storage outage: a retryable 503
// with the storage_unavailable code and its fixed text, never the 400 "internal
// error" of a refused request (a retry then meets a purged bearer session, 401).
// The state is already consistent (the sweep above), so only the answer is judged.
func TestWebAuthnRegisterFinish_IOFaults_LostCommitAckAnswers503(t *testing.T) {
	res := sweepRegisterFinishIOFaults(t, false)
	if len(res.lostAckAnswers) == 0 {
		t.Fatal("the sweep never lost the acknowledgement of a committed passkey: the check is vacuous")
	}
	const want503 = "HTTP 503: {\"code\":503,\"error\":\"storage_unavailable\",\"message\":\"storage temporarily unavailable, please retry\""
	for _, a := range res.lostAckAnswers {
		if !strings.Contains(a, want503) {
			t.Errorf("%s: want a retryable 503 storage_unavailable answer", a)
		}
	}
}

// The pool's planted defect reports a refused write as done: a passkey then
// commits while its webauthn.registered INSERT never ran.
//
// On Postgres that INSERT reads its row back (INSERT ... RETURNING through
// QueryRow, PERF-AUDIT-LOCK-1), so the swallowed audit INSERT fails the append
// and the passkey rolls back with it: the plant can no longer commit a passkey
// without its row there, and must not. The first check must still fire against
// the plant (a swallowed passkey INSERT next to a committed row).
func TestWebAuthnRegisterFinish_IOFaults_PlantedAuditSwallowIsCaught(t *testing.T) {
	res := sweepRegisterFinishIOFaults(t, true)
	if res.postgres {
		fired := false
		for _, v := range res.violations {
			if strings.Contains(v, "passkey(s) but 0 webauthn.registered") {
				t.Errorf("Postgres: a swallowed webauthn.registered INSERT committed the passkey without its row: %s", v)
			}
			fired = fired || strings.Contains(v, "webauthn.registered row(s) and")
		}
		if !fired {
			t.Fatalf("the first check never fired against the planted swallow; violations: %v", res.violations)
		}
		return
	}
	for _, v := range res.violations {
		if strings.Contains(v, "passkey(s) but 0 webauthn.registered") {
			return
		}
	}
	t.Fatalf("a passkey committed without its audit row went unnoticed; violations: %v", res.violations)
}
