package core

// mfa_factor_audit_fail_closed_test.go — #4718, the MFA rows: enrolment start,
// activation, disable and recovery-code regeneration commit with their audit row
// (withAuditedMutation). Red on main: each committed first and wrote its row
// after the commit through c.storage with the result discarded, so under an audit
// outage the factor change stood and the call reported success.
//
// The outage is failAuditTxStorage (secret_mutation_audit_untagged_test.go): it
// refuses one event type on every handle, transaction-scoped ones included.

import (
	"context"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// newMFAOutageCore is newMFATestCore with a disarmed audit outage in front of
// its storage.
func newMFAOutageCore(t *testing.T) (*KeyorixCore, *auditOutage, func() int64, time.Time) {
	t.Helper()
	c, db, fixed := newMFATestCore(t)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)
	secretRows := func() int64 {
		var n int64
		require.NoError(t, db.Model(&models.MFASecret{}).Where("user_id = ?", 1).Count(&n).Error)
		return n
	}
	return c, o, secretRows, fixed
}

// refused runs f with eventType refused and requires that the refusal fired.
func refused(t *testing.T, o *auditOutage, eventType string, f func() error) error {
	t.Helper()
	o.arm(eventType)
	err := f()
	fired := o.fired()
	o.arm("")
	require.Positive(t, fired, "%s was never written", eventType)
	return err
}

func totpAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	require.NoError(t, err)
	return code
}

func TestMFAFactorAudit_BeginEnrollment_AuditOutageStoresNoSecret(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, o, secretRows, _ := newMFAOutageCore(t)

	var secret string
	err := refused(t, o, "mfa.enrolled", func() error {
		var err error
		_, secret, err = c.BeginMFAEnrollment(ctx, 1)
		return err
	})
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "an enrolment whose row was refused must not report success")
	assert.Empty(t, secret, "the TOTP seed must not reach the caller")
	assert.Zero(t, secretRows(), "no pending secret may be stored without its row")

	_, secret, err = c.BeginMFAEnrollment(ctx, 1)
	require.NoError(t, err)
	assert.NotEmpty(t, secret)
	assert.EqualValues(t, 1, secretRows())
}

func TestMFAFactorAudit_Activate_AuditOutageLeavesMFAOff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)
	_, secret, err := c.BeginMFAEnrollment(ctx, 1)
	require.NoError(t, err)

	var codes []string
	err = refused(t, o, "mfa.activated", func() error {
		var err error
		codes, err = c.ActivateMFA(ctx, 1, totpAt(t, secret, fixed.Add(-30*time.Second)), mfaTestPassword, "")
		return err
	})
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "an activation whose row was refused must not report success")
	assert.Empty(t, codes, "no recovery code may be returned")
	assert.False(t, mfaEnabledInDB(t, db), "MFA must stay off")
	assert.Zero(t, unusedRecoveryCodes(t, db), "no recovery code may be stored")

	// The audit log is back: the next code activates (the refused one's step stays burned).
	codes, err = c.ActivateMFA(ctx, 1, totpAt(t, secret, fixed), mfaTestPassword, "")
	require.NoError(t, err)
	assert.Len(t, codes, mfaRecoveryCodeCount)
	assert.True(t, mfaEnabledInDB(t, db))
	assert.Len(t, auditDescriptions(t, db, "mfa.activated"), 1)
}

func TestMFAFactorAudit_Disable_AuditOutageLeavesMFAOn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	secret, _ := activateMFAForTest(t, c, fixed)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	err := refused(t, o, "mfa.disabled", func() error {
		return c.DisableMFA(ctx, 1, totpAt(t, secret, fixed), "", "")
	})
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a disable whose row was refused must not report success")
	assert.True(t, mfaEnabledInDB(t, db), "MFA must stay on")
	assert.EqualValues(t, mfaRecoveryCodeCount, unusedRecoveryCodes(t, db), "the recovery codes must survive")

	c.now = func() time.Time { return fixed.Add(30 * time.Second) }
	require.NoError(t, c.DisableMFA(ctx, 1, totpAt(t, secret, fixed.Add(30*time.Second)), "", ""))
	assert.False(t, mfaEnabledInDB(t, db))
	assert.Len(t, auditDescriptions(t, db, "mfa.disabled"), 1)
}

// The recovery-code path answers every failure after the code matched like a
// wrong code (#2740 option C); a refused row is one of them. The disable rolls
// back with the consume, so the code is still unused and works once the log is back.
func TestMFAFactorAudit_DisableWithRecoveryCode_AuditOutageLeavesMFAOnAndTheCodeUnused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	_, codes := activateMFAForTest(t, c, fixed)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	err := refused(t, o, "mfa.disabled", func() error { return c.DisableMFA(ctx, 1, codes[0], "", "") })
	require.Error(t, err, "a disable whose row was refused must not report success")
	assert.True(t, mfaEnabledInDB(t, db), "MFA must stay on")
	assert.EqualValues(t, mfaRecoveryCodeCount, unusedRecoveryCodes(t, db), "the recovery code must not be consumed")

	require.NoError(t, c.DisableMFA(ctx, 1, codes[0], "", ""))
	assert.False(t, mfaEnabledInDB(t, db))
	disabled := auditDescriptions(t, db, "mfa.disabled")
	require.Len(t, disabled, 1)
	assert.Contains(t, disabled[0], "method: recovery_code")
}

func TestMFAFactorAudit_RegenerateRecoveryCodes_AuditOutageKeepsTheOldSet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db, fixed := newMFATestCore(t)
	secret, old := activateMFAForTest(t, c, fixed)
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)

	var fresh []string
	err := refused(t, o, "mfa.recovery_codes_regenerated", func() error {
		var err error
		fresh, err = c.RegenerateMFARecoveryCodes(ctx, 1, totpAt(t, secret, fixed), "")
		return err
	})
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a regeneration whose row was refused must not report success")
	assert.Empty(t, fresh, "no new recovery code may be returned")
	assert.EqualValues(t, mfaRecoveryCodeCount, unusedRecoveryCodes(t, db), "the old set must survive")

	// An old code still works: the set was not replaced.
	fresh, err = c.RegenerateMFARecoveryCodes(ctx, 1, old[0], "")
	require.NoError(t, err)
	assert.Len(t, fresh, mfaRecoveryCodeCount)
	assert.Len(t, auditDescriptions(t, db, "mfa.recovery_codes_regenerated"), 1)
}
