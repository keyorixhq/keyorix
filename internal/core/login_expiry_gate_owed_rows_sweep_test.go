package core

// login_expiry_gate_owed_rows_sweep_test.go — LOGIN-GATE-SWEEP-TAILS-1 item 2.
// The two expiry-gate fault sweeps (login_expiry_gate_fault_sweep_test.go for the
// password login, mfa_login_expiry_gate_fault_sweep_test.go for the second
// factor) assert what the login answered and what the lockout cost. They did not
// look at the audit log. This is the audit half, over the same faulted calls.
//
// A login that the expiry gate moved to password_reset_required is an automatic
// narrowing (ADR-112 Amendment 9, rules 2 and 9): the state change and its
// account.password_reset_required row commit together, or the row is owed as a
// pending_audit_events record (FIX-AUDIT-OUTAGE-NARROWING-1, G19;
// password_expiry_gate_owed_test.go drives the outage). So for every faulted call:
//
//   - the account in password_reset_required has that row, written or owed,
//     whatever the login answered (the effect never lands without its row);
//   - a delivered login also has its own login row (auth.login, or
//     mfa.login_verified for the second factor), committed with the session
//     (#4718): a session is never delivered without it.
//
// The unfaulted login is checked first as the control: it delivers, and both rows
// are there, so the assertions below cannot be vacuous.

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const expiryGateEventType = "account.password_reset_required"

// expiryGateRows counts the gate's row for user 1: written to the audit log, and
// owed as a pending record.
func expiryGateRows(t *testing.T, db *gorm.DB) (written, owed int64) {
	t.Helper()
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", expiryGateEventType).Count(&written).Error)
	require.NoError(t, db.Model(&models.PendingAuditEvent{}).Where("event_type = ?", expiryGateEventType).Count(&owed).Error)
	return written, owed
}

// requireExpiryGateRow fails when the account is in password_reset_required with
// neither the gate's row nor its owed record.
func requireExpiryGateRow(t *testing.T, db *gorm.DB, what string) {
	t.Helper()
	written, owed := expiryGateRows(t, db)
	assert.Positive(t, written+owed,
		"%s: the account is password_reset_required but its %s row is neither written nor owed (written=%d, owed=%d)",
		what, expiryGateEventType, written, owed)
}

// requireLoginRows fails when a delivered login lacks one of its own rows.
func requireLoginRows(t *testing.T, db *gorm.DB, what string, eventTypes ...string) {
	t.Helper()
	for _, et := range eventTypes {
		assert.Positive(t, auditCount(t, db, et), "%s: the session was delivered without its %s row", what, et)
	}
}

func TestLogin_ExpiryGateDeliveredOutcomesCarryTheirAuditRows(t *testing.T) {
	t.Parallel()
	loginExpiryGateOwedRows(t, newLockoutTestCore)
}

// The same sweep over a migrated Postgres database (skipped without
// KEYORIX_TEST_PG_DSN).
func TestLogin_ExpiryGateDeliveredOutcomesCarryTheirAuditRows_Postgres(t *testing.T) {
	pgTestDSN(t)
	t.Parallel()
	loginExpiryGateOwedRows(t, newLockoutTestCorePostgres)
}

func loginExpiryGateOwedRows(t *testing.T, mk lockoutCoreFactory) {
	t.Helper()

	// Control: the unfaulted expired login delivers, with both rows.
	c, db := newExpiryGateCoreOn(t, mk, true)
	_, _, _, err := c.LoginPending(context.Background(), &LoginRequest{Username: "alice", Password: lockoutTestPassword})
	require.NoError(t, err)
	require.Equal(t, AccountPasswordResetRequired, NormalizeAccountState(reloadUser(t, db).AccountState))
	requireExpiryGateRow(t, db, "control")
	requireLoginRows(t, db, "control", "auth.login")

	kinds := []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError}
	for _, g := range expiryGateCalls(t, mk) {
		for _, kind := range kinds {
			name := fmt.Sprintf("%s#%d/%s", g.method, g.nth, kind)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				pc, pdb := newExpiryGateCoreOn(t, mk, true)
				fs := faultstorage.NewFaultyStorage(pc.storage, &faultstorage.FaultSpec{
					Method: g.method, NthCall: g.nth, Kind: kind, Err: errors.New("injected: " + name),
				})
				pc.storage = fs
				_, _, _, perr := pc.LoginPending(context.Background(), &LoginRequest{Username: "alice", Password: lockoutTestPassword})
				require.True(t, fs.Fired(), "%s must have fired", name)

				if NormalizeAccountState(reloadUser(t, pdb).AccountState) == AccountPasswordResetRequired {
					requireExpiryGateRow(t, pdb, name)
				}
				if perr == nil {
					requireLoginRows(t, pdb, name, "auth.login")
				}
			})
		}
	}
}

func TestVerifyMFALogin_ExpiryGateDeliveredOutcomesCarryTheirAuditRows(t *testing.T) {
	t.Parallel()
	mfaExpiryGateOwedRows(t, newMFATestCore)
}

// The same sweep over a migrated Postgres database (skipped without
// KEYORIX_TEST_PG_DSN).
func TestVerifyMFALogin_ExpiryGateDeliveredOutcomesCarryTheirAuditRows_Postgres(t *testing.T) {
	pgTestDSN(t)
	t.Parallel()
	mfaExpiryGateOwedRows(t, newMFATestCorePostgresMigrated)
}

func mfaExpiryGateOwedRows(t *testing.T, mk mfaCoreFactory) {
	t.Helper()

	kinds := []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError}
	for _, e := range mfaGateEntries {
		t.Run(e.name, func(t *testing.T) {
			t.Parallel()
			loginRows := []string{"mfa.login_verified"}
			if e.name == "recovery-code" {
				loginRows = append(loginRows, "mfa.recovery_used")
			}

			// Control: the unfaulted expired login delivers, with both rows.
			cw := newMFAGateWorld(t, mk, e, true)
			co := cw.attempt(t, cw.code)
			require.Nil(t, co.panicked)
			require.NoError(t, co.err)
			require.Equal(t, AccountPasswordResetRequired, co.state)
			requireExpiryGateRow(t, cw.db, "control")
			requireLoginRows(t, cw.db, "control", loginRows...)

			for _, g := range mfaSweepCalls(t, mk, e) {
				for _, kind := range kinds {
					name := fmt.Sprintf("%s#%d/%s", g.method, g.nth, kind)
					t.Run(name, func(t *testing.T) {
						t.Parallel()
						w := newMFAGateWorld(t, mk, e, true)
						fs := faultstorage.NewFaultyStorage(w.c.storage, &faultstorage.FaultSpec{
							Method: g.method, NthCall: g.nth, Kind: kind, Err: errors.New("injected: " + name),
						})
						w.c.storage = fs
						o := w.attempt(t, w.code)
						require.True(t, fs.Fired(), "%s must have fired", name)

						if o.state == AccountPasswordResetRequired {
							requireExpiryGateRow(t, w.db, name)
						}
						if o.err == nil && o.panicked == nil {
							requireLoginRows(t, w.db, name, loginRows...)
						}
					})
				}
			}
		})
	}
}
