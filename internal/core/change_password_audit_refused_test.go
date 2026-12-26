package core

// change_password_audit_refused_test.go — AUDIT-PWCHANGE-1: a self-service
// password change commits with its auth.password_changed row
// (withAuditedMutation). Red on main: applyNewPassword committed the new hash
// and the session purge first and ChangePassword appended the row afterwards
// through c.storage with the result discarded, so under an audit outage the
// password changed, the other sessions ended and the call reported success with
// no audit row, only a SECURITY log line.
//
// The outage is failAuditTxStorage (secret_mutation_audit_untagged_test.go): it
// refuses one event type on every handle, transaction-scoped ones included.
// SQLite always; PostgreSQL (a refused statement aborts the transaction) skipped
// without KEYORIX_TEST_PG_DSN.

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const pwChangeAuditNewPassword = "Brand#New-Passw0rd-99"

func TestChangePassword_AuditRefused_PasswordUnchanged(t *testing.T) {
	for _, backend := range []struct {
		name string
		open func(*testing.T) *ctaReview
	}{
		{"sqlite", newCTAReviewSQLite},
		{"postgres", newCTAReview},
	} {
		t.Run(backend.name, func(t *testing.T) {
			w := newGovWorld(t, backend.open(t))
			u := w.f.user("pwchange-audit-"+backend.name, "")
			exp := time.Now().Add(time.Hour)
			for i := range 2 {
				require.NoError(t, w.f.dbA.Create(&models.Session{
					UserID: u.ID, SessionToken: fmt.Sprintf("pwchange-audit-%s-%d", backend.name, i), ExpiresAt: &exp,
				}).Error)
			}
			readUser := func() models.User {
				var got models.User
				require.NoError(t, w.f.dbA.First(&got, u.ID).Error)
				return got
			}
			changedRows := func() int64 {
				return w.count(&models.AuditEvent{}, "event_type = ? AND user_id = ?", "auth.password_changed", u.ID)
			}
			before := readUser()

			w.outage.arm("auth.password_changed")
			err := w.c.ChangePassword(w.ctx, u.ID, auditDiscardedPGPassword, pwChangeAuditNewPassword, "")
			fired := w.outage.fired()
			w.outage.arm("")

			require.Positive(t, fired, "the auth.password_changed row must have been attempted")
			require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a change whose row cannot be written is refused")
			after := readUser()
			assert.Equal(t, before.PasswordHash, after.PasswordHash, "rolled back: the old password hash stands")
			assert.Equal(t, before.PasswordChangedAt == nil, after.PasswordChangedAt == nil, "rolled back: password_changed_at")
			if before.PasswordChangedAt != nil && after.PasswordChangedAt != nil {
				assert.True(t, before.PasswordChangedAt.Equal(*after.PasswordChangedAt), "rolled back: password_changed_at")
			}
			assert.EqualValues(t, 2, w.count(&models.Session{}, "user_id = ?", u.ID), "rolled back: the other sessions were not ended")
			assert.Zero(t, changedRows(), "no row without its change")

			// Calibration: with the outage gone the same request commits with its row,
			// so the old password really was still the valid one.
			require.NoError(t, w.c.ChangePassword(w.ctx, u.ID, auditDiscardedPGPassword, pwChangeAuditNewPassword, ""))
			assert.NotEqual(t, before.PasswordHash, readUser().PasswordHash)
			assert.Zero(t, w.count(&models.Session{}, "user_id = ?", u.ID), "the delivered change ends every session")
			assert.EqualValues(t, 1, changedRows(), "the delivered change has exactly one row")
		})
	}
}
