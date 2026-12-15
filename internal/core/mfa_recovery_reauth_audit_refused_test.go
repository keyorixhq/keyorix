// mfa_recovery_reauth_audit_refused_test.go — AUDIT-DISCARDED-RESULT-1 (#4718):
// the mfa.reauth_verified row of a recovery-code re-authentication commits with
// the change it licenses. It used to be appended after the commit with its result
// discarded, so an audit log that refused it left MFA disabled (or the recovery
// set replaced) with no re-authentication record, reported as success.
package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestRecoveryReauth_RefusedReauthRowRollsBackTheChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	cc, cdb, cfixed := newMFATestCore(t)
	cc.loginLockout = postVerdictParityPolicy
	activateMFAForTest(t, cc, cfixed)
	putAtThresholdMinusOne(t, cdb, 1)
	wrong := cc.DisableMFA(ctx, 1, "ZZZZZ-ZZZZZ", "", "")
	require.ErrorIs(t, wrong, ErrReauthRejected)
	control := readLockoutState(t, cdb, 1)

	for _, op := range []string{"disable", "regenerate"} {
		t.Run(op, func(t *testing.T) {
			c, db, fixed := newMFATestCore(t)
			c.loginLockout = postVerdictParityPolicy
			_, codes := activateMFAForTest(t, c, fixed)
			putAtThresholdMinusOne(t, db, 1)
			before := len(auditDescriptions(t, db, "mfa.reauth_verified"))
			var codeIDs []uint
			require.NoError(t, db.Model(&models.MFARecoveryCode{}).Where("user_id = ?", 1).Order("id").Pluck("id", &codeIDs).Error)

			outage := &auditOutage{}
			outage.arm("mfa.reauth_verified")
			base := c.storage
			c.storage = failAuditTxStorage(base, outage)
			var err error
			if op == "disable" {
				err = c.DisableMFA(ctx, 1, codes[0], "", "")
			} else {
				_, err = c.RegenerateMFARecoveryCodes(ctx, 1, codes[0], "")
			}
			c.storage = base

			require.Positive(t, outage.fired(), "the mfa.reauth_verified row must have been attempted")
			require.ErrorIs(t, err, ErrReauthRejected, "a re-auth that cannot be recorded is not granted")
			assert.Equal(t, wrong.Error(), err.Error(), "byte-identical to a wrong code")
			assert.True(t, mfaEnabledInDB(t, db), "rolled back: MFA still on")
			assert.Equal(t, int64(mfaRecoveryCodeCount), unusedRecoveryCodes(t, db), "rolled back: the code is still unused and the set unchanged")
			var after []uint
			require.NoError(t, db.Model(&models.MFARecoveryCode{}).Where("user_id = ?", 1).Order("id").Pluck("id", &after).Error)
			assert.Equal(t, codeIDs, after, "rolled back: the same recovery set, not a replacement")
			assert.Len(t, auditDescriptions(t, db, "mfa.reauth_verified"), before, "no re-auth row without its change")
			assert.Empty(t, auditDescriptions(t, db, "mfa.disabled"), "no change row either")
			requireSameLockoutCost(t, control, readLockoutState(t, db, 1), op+" with its re-auth row refused")
			assert.NotEmpty(t, auditDescriptions(t, db, "mfa.error"), "audited distinctly for an operator")
		})
	}
}
