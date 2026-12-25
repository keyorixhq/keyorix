package core

// session_second_factor_confirm_test.go — ADR-135 D2.7: a confirmed TOTP code
// stamps the calling session and no other; a recovery code and a PAT caller stamp
// nothing; impersonation and setup-only sessions are refused in core before any
// code is evaluated; a refused audit row or a stamp that cannot land leaves
// neither stamp nor grant; and the storage write itself only ever matches a live
// session of the caller that may carry the stamp. File-backed SQLite and Postgres.

import (
	"context"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

type confirmWorld struct {
	c      *KeyorixCore
	db     *gorm.DB
	fixed  time.Time
	secret string
	codes  []string
}

func newConfirmWorld(t *testing.T, mk mfaCoreFactory) *confirmWorld {
	t.Helper()
	c, db, fixed := mk(t)
	c.loginLockout = LoginLockoutPolicy{Enabled: true, MaxAttempts: 5, Window: time.Hour, BaseCooldown: 15 * time.Minute, MaxCooldown: time.Hour}
	secret, codes := activateMFAForTest(t, c, fixed)
	return &confirmWorld{c: c, db: db, fixed: fixed, secret: secret, codes: codes}
}

// session mints a session the way SSO does (no second factor) and applies mut to
// its row.
func (w *confirmWorld) session(t *testing.T, mut map[string]any) *models.Session {
	t.Helper()
	ctx := context.Background()
	s, err := w.c.mintAuditedLoginSessionFor(ctx, 1, "ua", "ip", false, func(tgt auditTarget) {
		w.c.writeAuditEventFullOn(ctx, tgt, "sso.login", actorPtr(1), nil, nil, "ip", "test sso login")
	})
	require.NoError(t, err)
	if len(mut) > 0 {
		require.NoError(t, w.db.Model(&models.Session{}).Where("id = ?", s.ID).Updates(mut).Error)
	}
	return s
}

func (w *confirmWorld) stamped(t *testing.T, id uint) bool {
	t.Helper()
	var s models.Session
	require.NoError(t, w.db.First(&s, id).Error)
	return s.SecondFactor
}

func (w *confirmWorld) liveGrant(t *testing.T) bool {
	t.Helper()
	ok, err := w.c.HasActiveMFAStepUp(context.Background(), 1, models.MFAStepUpPurposeRestrictedSecretRead)
	require.NoError(t, err)
	return ok
}

func TestConfirmSecondFactor_StampsOnlyTheCallingSession(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newConfirmWorld(t, mk)
		a, b := w.session(t, nil), w.session(t, nil)
		code := totpAt(t, w.secret, w.fixed)

		stamped, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, code)
		require.NoError(t, err)
		assert.True(t, stamped)
		assert.True(t, w.stamped(t, a.ID), "the calling session is stamped")
		assert.False(t, w.stamped(t, b.ID), "another session of the same user is not")

		_, err = w.c.VerifyMFAStepUpForSession(context.Background(), 1, &b.ID, code)
		require.Error(t, err, "single use: the consumed code cannot stamp a second session")
		assert.False(t, w.stamped(t, b.ID))
		assert.True(t, w.liveGrant(t), "the step-up grant is issued as before")

		rows := auditDescriptions(t, w.db, EventSessionSecondFactorConfirmed)
		require.Len(t, rows, 1)
		assert.Contains(t, rows[0], "factor=totp")

		facts, err := w.c.ResolveSessionAuthFacts(context.Background(), 1, a.SessionToken, "grpc")
		require.NoError(t, err)
		assert.True(t, facts.SecondFactor, "the per-request facts both transports read carry the stamp")
	})
}

func TestConfirmSecondFactor_RecoveryCodeAndPATDoNotStamp(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newConfirmWorld(t, mk)
		a := w.session(t, nil)

		stamped, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, w.codes[0])
		require.NoError(t, err)
		assert.False(t, stamped, "a recovery code keeps its grant but never stamps (ADR-135 D2.1)")
		assert.True(t, w.liveGrant(t))

		stamped, err = w.c.VerifyMFAStepUpForSession(context.Background(), 1, nil, totpAt(t, w.secret, w.fixed))
		require.NoError(t, err)
		assert.False(t, stamped, "a PAT or machine principal has no session to stamp")

		assert.False(t, w.stamped(t, a.ID))
		assert.Empty(t, auditDescriptions(t, w.db, EventSessionSecondFactorConfirmed))
	})
}

func TestConfirmSecondFactor_UnstampableSessionRefusedInCoreBeforeTheCode(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newConfirmWorld(t, mk)
		code := totpAt(t, w.secret, w.fixed)
		other := uint(999999)
		for name, mut := range map[string]map[string]any{
			"impersonation": {"impersonated_by": 1},
			"setup-only":    {"setup_only": true},
			"another user":  {"user_id": other},
		} {
			s := w.session(t, mut)
			_, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &s.ID, code)
			require.ErrorIs(t, err, ErrSessionCannotConfirmSecondFactor, name)
			assert.False(t, w.stamped(t, s.ID), name)
		}
		assert.Zero(t, failedLoginCount(t, w.db), "a refusal before the code is evaluated is not counted")
		assert.False(t, w.liveGrant(t))

		// The code was never consumed: it still confirms on a session that may carry the stamp.
		ok := w.session(t, nil)
		stamped, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &ok.ID, code)
		require.NoError(t, err)
		assert.True(t, stamped)
	})
}

func TestConfirmSecondFactor_NoFactorEnrolledSaysEnrolFirst(t *testing.T) {
	c, db, _ := newMFATestCore(t)
	_, err := c.VerifyMFAStepUpForSession(context.Background(), 1, nil, "123456")
	require.ErrorIs(t, err, ErrNoSecondFactorEnrolled)
	assert.Contains(t, err.Error(), "enrol a second factor")
	assert.Zero(t, failedLoginCount(t, db))
}

func TestConfirmSecondFactor_AuditRefusedLeavesNoStamp(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newConfirmWorld(t, mk)
		a := w.session(t, nil)
		o := &auditOutage{}
		w.c.storage = failAuditTxStorage(w.c.storage, o)

		err := refused(t, o, EventSessionSecondFactorConfirmed, func() error {
			_, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, totpAt(t, w.secret, w.fixed))
			return err
		})
		require.ErrorIs(t, err, ErrLoginPostVerdict, "denied like a wrong code (post-verdict)")
		assert.False(t, w.stamped(t, a.ID), "the stamp rolls back with its refused row")
		assert.False(t, w.liveGrant(t), "and so does the grant")
		assert.Empty(t, auditDescriptions(t, w.db, EventSessionSecondFactorConfirmed))
		assert.Equal(t, 1, failedLoginCount(t, w.db), "counted like a wrong code")
	})
}

func TestConfirmSecondFactor_StampThatCannotLandFailsClosed(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newConfirmWorld(t, mk)
		a := w.session(t, nil)
		// The session turns unstampable between the pre-check and the write (a
		// concurrent refresh rotated it): the conditional update matches nothing.
		w.c.storage = hooked(w.c.storage, &storeHooks{
			WrapTx: true,
			MarkSessionSecondFactor: func(next storage.Storage, ctx context.Context, sessionID, userID uint) (bool, error) {
				return false, nil
			},
		})
		_, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, totpAt(t, w.secret, w.fixed))
		require.ErrorIs(t, err, ErrLoginPostVerdict)
		assert.False(t, w.stamped(t, a.ID))
		assert.False(t, w.liveGrant(t), "no grant without its stamp")
		assert.Empty(t, auditDescriptions(t, w.db, EventSessionSecondFactorConfirmed))
	})
}

func TestMarkSessionSecondFactor_OnlyALiveSessionOfTheCallerThatMayCarryIt(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		w := newConfirmWorld(t, mk)
		ctx := context.Background()
		for name, mut := range map[string]map[string]any{
			"impersonation": {"impersonated_by": 1},
			"setup-only":    {"setup_only": true},
			"rotated":       {"rotated_at": w.fixed},
		} {
			s := w.session(t, mut)
			marked, err := w.c.storage.MarkSessionSecondFactor(ctx, s.ID, 1)
			require.NoError(t, err, name)
			assert.False(t, marked, name)
			assert.False(t, w.stamped(t, s.ID), name)
		}
		s := w.session(t, nil)
		marked, err := w.c.storage.MarkSessionSecondFactor(ctx, s.ID, 2)
		require.NoError(t, err)
		assert.False(t, marked, "another user's session id")
		marked, err = w.c.storage.MarkSessionSecondFactor(ctx, s.ID, 1)
		require.NoError(t, err)
		assert.True(t, marked)
		assert.True(t, w.stamped(t, s.ID))
	})
}

func TestConfirmSecondFactor_PasskeyReauthStampsTheCallingSession(t *testing.T) {
	c, db := newWebAuthnSpecTestCore(t)
	ctx := context.Background()
	seedSpecCredential(t, c, db, 1)
	mint := func() *models.Session {
		s, err := c.mintAuditedLoginSessionFor(ctx, 1, "ua", "ip", false, func(tgt auditTarget) {
			c.writeAuditEventFullOn(ctx, tgt, "sso.login", actorPtr(1), nil, nil, "ip", "test sso login")
		})
		require.NoError(t, err)
		return s
	}
	stamped := func(id uint) bool {
		var s models.Session
		require.NoError(t, db.First(&s, id).Error)
		return s.SecondFactor
	}
	parsed, challenge := specLoginAssertion(t)
	token, err := c.storeWebAuthnSession(ctx, 1, webauthnReauthSessionPurpose, &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
	require.NoError(t, err)

	imp := mint()
	require.NoError(t, db.Model(&models.Session{}).Where("id = ?", imp.ID).Update("impersonated_by", 1).Error)
	_, err = c.FinishWebAuthnReauthForSession(ctx, 1, &imp.ID, token, parsed)
	require.ErrorIs(t, err, ErrSessionCannotConfirmSecondFactor)
	assert.False(t, stamped(imp.ID))

	// Refused before the ceremony: the reauth session was not consumed.
	a, b := mint(), mint()
	ok, err := c.FinishWebAuthnReauthForSession(ctx, 1, &a.ID, token, parsed)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.True(t, stamped(a.ID))
	assert.False(t, stamped(b.ID))
	rows := auditDescriptions(t, db, EventSessionSecondFactorConfirmed)
	require.Len(t, rows, 1)
	assert.Contains(t, rows[0], "factor=passkey")

	_, err = c.FinishWebAuthnReauthForSession(ctx, 1, &b.ID, token, parsed)
	require.Error(t, err, "single use: the consumed ceremony cannot stamp a second session")
	assert.False(t, stamped(b.ID))
}
