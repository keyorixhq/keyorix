// webauthn_clone_signal_panic_test.go — LOGIN-PANIC-TAILS-1: a PANIC in the
// storage calls of a passkey login's clone refusal (internal/core webauthn.go
// rejectIfCloned) is answered like the clone refusal itself.
//
// rejectIfCloned runs only after the assertion verified, so a wrong assertion
// never reaches it. Driven through this package's real router, Recovery
// middleware included, a panic in the credential lookup, the disable or the
// owner's notification was answered with the Recovery 500 while the wrong
// assertion gets 401: the status code told the caller the signature was valid.
// opCatalog's login op never raises the clone signal (its stored counter is
// below the assertion's), so the registry sweep could not see these calls; this
// test raises it by setting the stored sign counter above the assertion's.
package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// cloneSignalMethods are the storage calls rejectIfCloned makes, one row per
// panic site.
var cloneSignalMethods = []string{"GetWebAuthnCredentialByCredID", "DisableWebAuthnCredential", "CreateNotification"}

// cloneSignalOutcome is what one clone-signal login left behind.
type cloneSignalOutcome struct {
	detail              string
	fired               bool
	cloneRows, sessions int64
	loginAttempts       int64
}

func TestWebAuthnCloneSignalPanic_AnsweredLikeTheCloneRefusal(t *testing.T) {
	const op = "REST POST /auth/webauthn/login/finish"
	var entry *operation
	for i := range opCatalog {
		if opCatalog[i].Key == op {
			entry = &opCatalog[i]
		}
	}
	if entry == nil {
		t.Fatalf("%s is not in opCatalog", op)
	}
	w := newFaultWorld(t, nil)
	drive := func(t *testing.T, raiseCounter bool, request func(context.Context, *faultWorld, any) (opResult, error), spec *faultstorage.FaultSpec) cloneSignalOutcome {
		t.Helper()
		ctx := context.Background()
		w.resetForReuse(t, nil)
		state, err := entry.Setup(ctx, w)
		if err != nil {
			t.Fatalf("setup: %v", err)
		}
		if raiseCounter {
			raiseStoredSignCount(t, w)
		}
		drainAllBackgroundGoroutines()
		var out cloneSignalOutcome
		count := func(model any, where ...any) int64 {
			var n int64
			q := w.db.Model(model)
			if len(where) > 0 {
				q = q.Where(where[0], where[1:]...)
			}
			if err := q.Count(&n).Error; err != nil {
				t.Fatalf("count: %v", err)
			}
			return n
		}
		clone0 := count(&models.AuditEvent{}, "event_type = ?", core.EventWebAuthnCloneDetected)
		sess0 := count(&models.Session{})
		w.faulty.Arm(spec)
		res, err := request(ctx, w, state)
		out.fired = w.faulty.Fired()
		w.faulty.Arm(nil)
		drainAllBackgroundGoroutines()
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		out.detail = res.Detail
		out.cloneRows = count(&models.AuditEvent{}, "event_type = ?", core.EventWebAuthnCloneDetected) - clone0
		out.sessions = count(&models.Session{}) - sess0
		out.loginAttempts = count(&models.LoginAttempt{})
		return out
	}

	// Calibration: with nothing armed the clone signal is refused with the
	// wrong-assertion response and audited, and a wrong assertion gets the same
	// response. Without this the panic rows below could be compared against a
	// login that never raised the signal.
	refused := drive(t, true, entry.Execute, nil)
	if refused.detail != wrongWebAuthnAssertionResponse || refused.cloneRows != 1 || refused.sessions != 0 {
		t.Fatalf("premise: the unfaulted clone signal must be refused like a wrong assertion and audited once; "+
			"got %q, %d clone row(s), %d session(s)", refused.detail, refused.cloneRows, refused.sessions)
	}
	if wrong := drive(t, false, wrongWebAuthnAssertionRequest, nil); wrong.detail != refused.detail {
		t.Fatalf("premise: a wrong assertion got %q, the clone refusal %q", wrong.detail, refused.detail)
	}

	for _, method := range cloneSignalMethods {
		t.Run(method, func(t *testing.T) {
			got := drive(t, true, entry.Execute, &faultstorage.FaultSpec{
				Method: method, NthCall: 1, Kind: faultstorage.KindPanic, Err: fmt.Errorf("injected %s panic", method),
			})
			if !got.fired {
				t.Fatalf("the armed %s panic did not fire: the clone path no longer calls it", method)
			}
			if got.detail != refused.detail {
				t.Errorf("response %q, the clone refusal (and a wrong assertion) get %q: the status code "+
					"answers whether the signature was valid", got.detail, refused.detail)
			}
			if got.cloneRows != 1 {
				t.Errorf("%d %s row(s) written, want 1: the clone signal must be audited however the "+
					"refusal's storage call failed", got.cloneRows, core.EventWebAuthnCloneDetected)
			}
			if got.sessions != 0 {
				t.Errorf("%d session(s) minted on a clone signal", got.sessions)
			}
			if got.loginAttempts != refused.loginAttempts {
				t.Errorf("%d LoginAttempt row(s), the clone refusal keeps %d: the slot must not depend on "+
					"how the refusal's storage call failed", got.loginAttempts, refused.loginAttempts)
			}
		})
	}
}

// raiseStoredSignCount sets every stored passkey's sign counter above any the
// spec assertion carries, so verifying it raises the clone signal.
func raiseStoredSignCount(t *testing.T, w *faultWorld) {
	t.Helper()
	var rows []models.WebAuthnCredential
	if err := w.db.Find(&rows).Error; err != nil {
		t.Fatalf("list credentials: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("no stored passkey to raise the counter of")
	}
	for _, r := range rows {
		var blob map[string]any
		if err := json.Unmarshal(r.CredentialBlob, &blob); err != nil {
			t.Fatalf("credential blob: %v", err)
		}
		auth, ok := blob["authenticator"].(map[string]any)
		if !ok {
			t.Fatalf("credential blob has no authenticator object: %s", r.CredentialBlob)
		}
		auth["signCount"] = 1 << 30
		b, err := json.Marshal(blob)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.db.Model(&models.WebAuthnCredential{}).Where("id = ?", r.ID).Update("credential_blob", b).Error; err != nil {
			t.Fatalf("raise counter: %v", err)
		}
	}
}
