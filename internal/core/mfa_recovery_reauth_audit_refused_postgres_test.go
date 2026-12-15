package core

// mfa_recovery_reauth_audit_refused_postgres_test.go — AUDIT-DISCARDED-RESULT-2
// (#4718): TestRecoveryReauth_RefusedReauthRowRollsBackTheChange on PostgreSQL,
// where a refused statement inside a transaction aborts it, driven on replica A
// of the ctaReview fixture. The outage is failAuditTxStorage, which refuses one
// event type on every handle, transaction-scoped ones included. Skipped without
// KEYORIX_TEST_PG_DSN.

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const auditDiscardedPGPassword = "UserPass123!xyz-long-enough" // ctaReview.user's password

func TestRecoveryReauth_RefusedReauthRowRollsBackTheChange_Postgres(t *testing.T) {
	w := newGovWorld(t, newCTAReview(t))
	fixed := time.Now().UTC().Truncate(time.Second)
	w.c.now = func() time.Time { return fixed }

	for _, op := range []string{"disable", "regenerate"} {
		t.Run(op, func(t *testing.T) {
			u := w.f.user("reauth-pg-"+op, "")
			_, secret, err := w.c.BeginMFAEnrollment(w.ctx, u.ID)
			require.NoError(t, err)
			code, err := totp.GenerateCode(secret, fixed.Add(-30*time.Second))
			require.NoError(t, err)
			codes, err := w.c.ActivateMFA(w.ctx, u.ID, code, auditDiscardedPGPassword, "")
			require.NoError(t, err)
			var codeIDs []uint
			require.NoError(t, w.f.dbA.Model(&models.MFARecoveryCode{}).Where("user_id = ?", u.ID).Order("id").Pluck("id", &codeIDs).Error)
			unused := func() int64 {
				return w.count(&models.MFARecoveryCode{}, "user_id = ? AND used_at IS NULL", u.ID)
			}
			unusedBefore := unused()
			rowsBefore := w.rows("mfa.reauth_verified")

			w.outage.arm("mfa.reauth_verified")
			if op == "disable" {
				err = w.c.DisableMFA(w.ctx, u.ID, codes[0], "", "")
			} else {
				_, err = w.c.RegenerateMFARecoveryCodes(w.ctx, u.ID, codes[0], "")
			}
			fired := w.outage.fired()
			w.outage.arm("")

			require.Positive(t, fired, "the mfa.reauth_verified row must have been attempted")
			require.ErrorIs(t, err, ErrReauthRejected, "a re-auth that cannot be recorded is not granted")
			require.EqualValues(t, 1, w.count(&models.User{}, "id = ? AND mfa_enabled = ?", u.ID, true), "rolled back: MFA still on")
			require.Equal(t, unusedBefore, unused(), "rolled back: the code is still unused")
			var after []uint
			require.NoError(t, w.f.dbA.Model(&models.MFARecoveryCode{}).Where("user_id = ?", u.ID).Order("id").Pluck("id", &after).Error)
			require.Equal(t, codeIDs, after, "rolled back: the same recovery set, not a replacement")
			require.Equal(t, rowsBefore, w.rows("mfa.reauth_verified"), "no re-auth row without its change")
		})
	}
}
