package core

// password_expiry_gate_owed_test.go — FIX-AUDIT-OUTAGE-NARROWING-1 (G19).
//
// A login whose password is past the max_age_days policy moves the account to
// password_reset_required (ADR-025). That is an automatic narrowing (ADR-112
// Amendment 9, rules 2 and 9): never blocked by the audit log, and its
// account.password_reset_required row is owed from the transaction that sets the
// state. Red on main: the gate wrote the state with no row at all, so the run
// below sees neither a row nor a pending record. Driven through Login, on real
// storage. SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"time"

	"github.com/stretchr/testify/require"

	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestPasswordExpiryGate_AuditOutage_RowOwed(t *testing.T) {
	runGovRowKinds(t, []govRowKind{{
		name: "password-expiry-gate", eventType: "account.password_reset_required", owed: true,
		setup: func(w *govWorld, tag string) govTarget {
			w.c.SetPasswordPolicy(PasswordPolicy{MaxAgeDays: 90})
			u := w.f.user("pexp-"+tag, "")
			expired := time.Now().Add(-100 * 24 * time.Hour)
			require.NoError(w.t, w.f.dbA.Model(&models.User{}).Where("id = ?", u.ID).Update("password_changed_at", expired).Error)
			return govTarget{
				mutate: func() error {
					_, got, err := w.c.Login(w.ctx, &LoginRequest{Username: u.Username, Password: "UserPass123!xyz-long-enough"})
					if err == nil {
						require.Equal(w.t, AccountPasswordResetRequired, got.AccountState)
					}
					return err
				},
				committed: func() bool {
					var cur models.User
					require.NoError(w.t, w.f.dbA.First(&cur, u.ID).Error)
					return cur.AccountState == AccountPasswordResetRequired
				},
			}
		},
	}})
}
