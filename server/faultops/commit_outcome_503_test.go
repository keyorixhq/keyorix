package faultops

// commit_outcome_503_test.go — COMMIT-OUTCOME-503-1.
//
// A security change whose audited transaction reports an error AFTER it asked to
// commit has an unknown outcome: the COMMIT may have landed with its
// acknowledgement lost (ioCommitAckLost) or never have reached the server
// (ioCommitNeverArrived). The client is told so with a retryable 503 and the fixed
// storage_unavailable text, never the 400 "internal error" of a refused request
// (a retry would then meet a purged bearer session, 401, and the client could not
// tell that the change had landed). For each op below, at the COMMIT of its
// mutation transaction (the ordinal that fires on the op's own audit row,
// LogAuditEvent#2, after the re-auth row LogAuditEvent#1):
//   - the answer is that 503;
//   - the state is consistent with the answer's ambiguity: the mutation's audit
//     row exists exactly when the commit landed.
// The re-auth row's own fault (LogAuditEvent#1) is the by-design wrong-credential
// answer and is not judged here.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

const commitOutcome503Prefix = "HTTP 503: {\"code\":503,\"error\":\"storage_unavailable\",\"message\":\"storage temporarily unavailable, please retry\""

// deletePasskeyOp removes the admin's only passkey (the audited, fail-closed
// direction) with the account password. It is not in opCatalog: it is driven here
// only for its commit outcome.
func deletePasskeyOp() operation {
	return operation{
		Key: "REST DELETE /api/v1/auth/webauthn/credentials/{id}",
		Setup: func(ctx context.Context, w *faultWorld) (any, error) {
			adminID, err := fuzzAdminUserID(w)
			if err != nil {
				return nil, err
			}
			if err := seedFuzzSpecCredential(w, adminID); err != nil {
				return nil, err
			}
			var id uint
			if err := w.db.Raw("SELECT id FROM web_authn_credentials LIMIT 1").Scan(&id).Error; err != nil {
				return nil, err
			}
			return id, nil
		},
		Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
			st, body, err := httpJSON(ctx, w, http.MethodDelete, fmt.Sprintf("/api/v1/auth/webauthn/credentials/%d", state.(uint)),
				map[string]any{"password": faultAdminPassword})
			if err != nil {
				return opResult{}, err
			}
			return httpResult(st, body), nil
		},
	}
}

func commitOutcomeOp(t *testing.T, key string) operation {
	t.Helper()
	if key == deletePasskeyOp().Key {
		return deletePasskeyOp()
	}
	for _, op := range opCatalog {
		if op.Key == key {
			return op
		}
	}
	t.Fatalf("%s is not in opCatalog", key)
	return operation{}
}

func TestCommitOutcome_AuditedSecurityChangesAnswer503(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		key   string
		event string // the audit row that commits with the change
	}{
		{webauthnRegisterFinishOpKey, "webauthn.registered"},
		{"REST POST /api/v1/auth/mfa/activate", "mfa.activated"},
		{"REST POST /api/v1/auth/mfa/disable", "mfa.disabled"},
		{"REST POST /api/v1/auth/mfa/recovery-codes/regenerate", "mfa.recovery_codes_regenerated"},
		{deletePasskeyOp().Key, "webauthn.credential_removed"},
	}
	w := buildReusableFaultWorld(t, nil)
	pool := installIOFaultPool(t, w)
	ctx := context.Background()
	for _, tc := range cases {
		t.Run(strings.NewReplacer("/", "_", " ", "_", "{", "", "}", "").Replace(tc.key), func(t *testing.T) {
			op := commitOutcomeOp(t, tc.key)
			for _, kind := range []ioFaultKind{ioCommitAckLost, ioCommitNeverArrived} {
				judged := 0
				for at := 1; ; at++ {
					if at > 64 {
						t.Fatalf("%s: the op still reached statement 64", kind)
					}
					w.resetForReuse(t, nil)
					state, err := op.Setup(ctx, w)
					if err != nil {
						t.Fatalf("setup: %v", err)
					}
					drainAllBackgroundGoroutines()
					pool.Arm(&ioFault{kind: kind, at: at})
					ex := execIOGuarded(ctx, w, op, state)
					fired, attr := pool.Fired()
					pool.Disarm()
					if ex.timedOut || ex.panicked != nil || ex.err != nil {
						t.Fatalf("%s@%d: timedOut=%v panicked=%v err=%v", kind, at, ex.timedOut, ex.panicked, ex.err)
					}
					if !fired {
						break
					}
					drainAllBackgroundGoroutines()
					if attr.method != "LogAuditEvent" || attr.nth != 2 {
						continue
					}
					judged++
					var rows int64
					if err := w.db.Raw("SELECT count(*) FROM audit_events WHERE event_type = ?", tc.event).Scan(&rows).Error; err != nil {
						t.Fatal(err)
					}
					label := fmt.Sprintf("%s@%d", kind, at)
					if !strings.HasPrefix(ex.res.Detail, commitOutcome503Prefix) {
						t.Errorf("%s: want a retryable 503 storage_unavailable answer, got %q", label, ex.res.Detail)
					}
					if landed := kind == ioCommitAckLost; (rows > 0) != landed {
						t.Errorf("%s: %d %s row(s), want the change landed=%v", label, rows, tc.event, landed)
					}
				}
				if judged == 0 {
					t.Errorf("%s: the sweep never faulted the mutation's own audit row (LogAuditEvent#2): the check is vacuous", kind)
				}
			}
		})
	}
}
