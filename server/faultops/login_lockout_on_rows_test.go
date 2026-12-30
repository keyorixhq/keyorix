package faultops

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestLockoutOnRows_AcceptOnlyTheDecidedState: the "#lockout_on" rows name the User
// table, so the table set alone would accept any content of it. Each real run is
// driven green first; then the counter is forged one way and the other, and a lock
// is forged, and the predicate must refuse every one.
func TestLockoutOnRows_AcceptOnlyTheDecidedState(t *testing.T) {
	forgeUser := func(in oracleInput, from, to string) oracleInput {
		rows := append([]string(nil), in.after.Tables["User"].Rows...)
		hit := false
		for i, r := range rows {
			if strings.Contains(r, from) {
				rows[i] = strings.Replace(r, from, to, 1)
				hit = true
			}
		}
		if !hit {
			t.Fatalf("premise: no User row contains %s: %v", from, rows)
		}
		out := in
		out.after = withTable(in.after, "User", tableSnapshot{Table: "User", Hash: "forged", Rows: rows})
		return out
	}

	t.Run("refused login counts one step", func(t *testing.T) {
		for _, c := range []struct {
			method string
			kind   faultstorage.FaultKind
		}{
			{"LockUserForUpdate", faultstorage.KindError},
			{"LockUserForUpdate", faultstorage.KindPanic},
			{"CreateSession", faultstorage.KindError},
		} {
			in, outcome, reason := driveFaultCase(t, loginLockoutOnOpKey, c.method, 1, c.kind)
			if outcome != driveObserved {
				t.Fatalf("%s/%s could not be driven (%s: %s)", c.method, c.kind, outcome, reason)
			}
			if got := lockoutOnRefusedState(in.before, in.after); got != "" {
				t.Fatalf("%s/%s: the real run is refused by the predicate: %s", c.method, c.kind, got)
			}
			want := `"FailedLoginAttempts":2`
			for name, bad := range map[string]oracleInput{
				"counter not moved":    forgeUser(in, want, `"FailedLoginAttempts":1`),
				"counter moved twice":  forgeUser(in, want, `"FailedLoginAttempts":3`),
				"account locked early": forgeUser(in, `"LoginLockoutCount":0`, `"LoginLockoutCount":1`),
			} {
				if lockoutOnRefusedState(bad.before, bad.after) == "" {
					t.Errorf("%s/%s: %s was accepted", c.method, c.kind, name)
				}
			}
		}
	})

	t.Run("failed clear leaves the counter", func(t *testing.T) {
		in, outcome, reason := driveFaultCase(t, loginLockoutOnOpKey, "UpdateLoginLockoutState", 1, faultstorage.KindError)
		if outcome != driveObserved {
			t.Fatalf("could not be driven (%s: %s)", outcome, reason)
		}
		if got := lockoutOnClearLeftState(in.before, in.after); got != "" {
			t.Fatalf("the real run is refused by the predicate: %s", got)
		}
		for name, bad := range map[string]oracleInput{
			"counter raised": forgeUser(in, `"FailedLoginAttempts":1`, `"FailedLoginAttempts":2`),
			"counter zeroed": forgeUser(in, `"FailedLoginAttempts":1`, `"FailedLoginAttempts":0`),
		} {
			if lockoutOnClearLeftState(bad.before, bad.after) == "" {
				t.Errorf("%s was accepted", name)
			}
		}
	})
}

// TestLockoutOnOp_FaultsAtTheLockoutRowHoldTheOracles runs the fuzzer's own
// iteration, with every oracle, on the faults that reach the lockout row of the
// lockout-ON login op: it is the oracle-health target of
// fo-login-lockout-recheck-panic-unrecovered (a panic in the lock re-check that
// core does not recover answers the correct password 500, which oracle (a) sees as
// an error that changed state). The full sweep of the op is
// KEYORIX_FAULTOPS_SWEEP_OPS='REST POST /auth/login#lockout_on' (TestOpFaultSweep).
func TestLockoutOnOp_FaultsAtTheLockoutRowHoldTheOracles(t *testing.T) {
	opIdx := -1
	for i, op := range opCatalog {
		if op.Key == loginLockoutOnOpKey {
			opIdx = i
		}
	}
	if opIdx < 0 || opIdx > 255 {
		t.Fatalf("op %q not addressable by one fuzz byte (index %d)", loginLockoutOnOpKey, opIdx)
	}
	methods := storageInterfaceMethodNames()
	ref := buildReusableFaultWorld(t, nil)
	w := buildReusableFaultWorld(t, nil)
	for _, c := range []struct {
		method string
		nth    int
		kind   faultstorage.FaultKind
	}{
		{"LockUserForUpdate", 1, faultstorage.KindError},
		{"LockUserForUpdate", 1, faultstorage.KindPanic},
		{"LockUserForUpdate", 2, faultstorage.KindError},
		{"LockUserForUpdate", 2, faultstorage.KindPanic},
		{"WithTransaction", 1, faultstorage.KindError},
		{"WithTransaction", 1, faultstorage.KindPanic},
		{"UpdateLoginLockoutState", 1, faultstorage.KindError},
		{"UpdateLoginLockoutState", 1, faultstorage.KindPanic},
	} {
		mi := slices.Index(methods, c.method)
		if mi < 0 {
			t.Fatalf("storage method %s not found", c.method)
		}
		kindByte := map[faultstorage.FaultKind]byte{faultstorage.KindError: 0, faultstorage.KindPanic: 1}[c.kind]
		data := encodeLegacyFuzzOp(opIdx, mi, c.nth, kindByte)
		t.Run(fmt.Sprintf("%s#%d/%s", c.method, c.nth, c.kind), func(t *testing.T) {
			runOneFuzzIterationWithWorlds(t, data, ref, w, func(oracleInput) {})
		})
	}
}
