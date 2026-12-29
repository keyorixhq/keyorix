package core

// webauthn_reauth_undo_test.go — a passkey re-authentication refused after its
// write landed (a lost commit acknowledgement, a panic after the commit) leaves
// no usable reauth grant and no stamp of THIS attempt: the grant is consumed and
// the stamp cleared, the owed rows end the trail, and the auth cache is evicted.
// An earlier live reauth grant and an earlier stamp survive. File-backed SQLite
// and Postgres (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/webauthnrp"
)

// grantRevokedEvent pins the wire name of EventUndeliveredStepUpGrantRevoked.
const grantRevokedEvent = "mfa.undelivered_stepup_grant_revoked"

// reauthWorld is a core with user 1 holding the spec-vector passkey, on one of
// the parity backends.
type reauthWorld struct {
	c     *KeyorixCore
	db    *gorm.DB
	fixed time.Time
}

func newReauthWorld(t *testing.T, mk mfaCoreFactory) *reauthWorld {
	t.Helper()
	c, db, fixed := mk(t)
	require.NoError(t, db.AutoMigrate(&models.WebAuthnCredential{}, &models.WebAuthnSession{},
		&models.Notification{}, &models.PendingAuditEvent{}))
	rp, err := webauthn.New(&webauthn.Config{
		RPID: "example.org", RPDisplayName: "Keyorix", RPOrigins: []string{"https://example.org"},
	})
	require.NoError(t, err)
	c.SetWebAuthn(webauthnrp.Wrap(rp))
	seedSpecCredential(t, c, db, 1)
	return &reauthWorld{c: c, db: db, fixed: fixed}
}

// session mints an SSO-like session (no second factor) and applies mut to it.
func (w *reauthWorld) session(t *testing.T, mut map[string]any) *models.Session {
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

func (w *reauthWorld) stamped(t *testing.T, id uint) bool {
	t.Helper()
	var s models.Session
	require.NoError(t, w.db.First(&s, id).Error)
	return s.SecondFactor
}

// liveReauthGrants are the IDs of user 1's live reauth grants.
func (w *reauthWorld) liveReauthGrants(t *testing.T) []uint {
	t.Helper()
	var ids []uint
	require.NoError(t, w.db.Model(&models.MFAStepUpGrant{}).
		Where("user_id = ? AND purpose = ? AND consumed_at IS NULL", 1, models.MFAStepUpPurposeReauth).
		Order("id").Pluck("id", &ids).Error)
	return ids
}

// earlierReauthGrant stores a live reauth grant of an earlier, delivered
// re-authentication: created before this attempt, expiring when this attempt's
// grant would (the order GetActiveMFAStepUpGrant uses cannot tell them apart).
func (w *reauthWorld) earlierReauthGrant(t *testing.T) uint {
	t.Helper()
	g := &models.MFAStepUpGrant{UserID: 1, Purpose: models.MFAStepUpPurposeReauth,
		ExpiresAt: w.fixed.Add(w.c.mfaStepUpWindow()), CreatedAt: time.Now().Add(-time.Minute)}
	require.NoError(t, w.db.Create(g).Error)
	return g.ID
}

// reauth runs one passkey re-authentication of user 1 for sessionID with a fresh
// ceremony; a panic is returned as an error so a missing recover fails the
// assertions instead of the test binary.
func (w *reauthWorld) reauth(t *testing.T, ctx context.Context, sessionID *uint) (stamped bool, err error) {
	t.Helper()
	parsed, challenge := specLoginAssertion(t)
	token, serr := w.c.storeWebAuthnSession(context.Background(), 1, webauthnReauthSessionPurpose,
		&webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
	require.NoError(t, serr)
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panicked out of FinishWebAuthnReauthForSession: %v", r)
		}
	}()
	return w.c.FinishWebAuthnReauthForSession(ctx, 1, sessionID, token, parsed)
}

// lastGrantEvent is the newest reauth-grant row of the trail.
func lastGrantEvent(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var ev models.AuditEvent
	require.NoError(t, db.Where("event_type IN ?", []string{"mfa.reauth_verified", grantRevokedEvent}).
		Order("id DESC").First(&ev).Error)
	return ev.EventType
}

func TestFinishWebAuthnReauth_RefusedReauthWhoseWriteLandedLeavesNoGrantOrStamp(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		for name, mode := range map[string]grantFaultMode{
			"error-after-commit":         grantErrorAfterCommit,
			"error-after-commit-lost-id": grantErrorAfterCommitCopy,
			"panic-after-commit":         grantPanicAfterCommit,
		} {
			t.Run(name, func(t *testing.T) {
				w := newReauthWorld(t, mk)
				a := w.session(t, nil)
				evicted := evictions(w.c)
				base := w.c.storage
				w.c.storage = (&grantFaultStorage{inner: base, mode: mode}).store()

				stamped, err := w.reauth(t, context.Background(), &a.ID)
				w.c.storage = base

				require.ErrorIs(t, err, ErrLoginPostVerdict, "refused like a failed assertion")
				assert.False(t, stamped)
				assert.Empty(t, w.liveReauthGrants(t), "the refused re-authentication must leave no usable reauth grant")
				assert.False(t, w.stamped(t, a.ID), "nor the stamp it set")
				assert.Len(t, auditDescriptions(t, w.db, "mfa.reauth_verified"), 1, "the landed rows stay: the log is append-only")
				revoked := auditDescriptions(t, w.db, grantRevokedEvent)
				require.Len(t, revoked, 1)
				assert.Contains(t, revoked[0], "purpose=reauth")
				assert.Equal(t, grantRevokedEvent, lastGrantEvent(t, w.db), "the grant trail ends revoked")
				cleared := auditDescriptions(t, w.db, stampClearedEvent)
				require.Len(t, cleared, 1)
				assert.Contains(t, cleared[0], "factor=passkey")
				assert.Equal(t, stampClearedEvent, lastStampEvent(t, w.db), "the stamp trail ends cleared")
				assert.Zero(t, auditCount(t, w.db, "mfa.undelivered_stepup_grant_unresolved"))
				assert.Zero(t, auditCount(t, w.db, "auth.undelivered_session_second_factor_unresolved"))
				assert.Contains(t, *evicted, storedTokenHash(t, w.db, a.ID), "the auth cache is evicted after the clear")

				facts, err := w.c.ResolveSessionAuthFacts(context.Background(), 1, a.SessionToken, "grpc")
				require.NoError(t, err)
				assert.False(t, facts.SecondFactor, "neither transport sees a confirmed session")
				ok, err := w.c.HasActiveMFAStepUp(context.Background(), 1, models.MFAStepUpPurposeReauth)
				require.NoError(t, err)
				assert.False(t, ok, "requireReauth sees no proof")
			})
		}
	})
}

func TestFinishWebAuthnReauth_RefusedReauthKeepsEarlierGrantAndStamp(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		for name, mode := range map[string]grantFaultMode{
			"error-after-commit":         grantErrorAfterCommit,
			"error-after-commit-lost-id": grantErrorAfterCommitCopy,
			"panic-after-commit":         grantPanicAfterCommit,
		} {
			t.Run(name, func(t *testing.T) {
				w := newReauthWorld(t, mk)
				earlier := w.earlierReauthGrant(t)
				a := w.session(t, map[string]any{"second_factor": true})
				base := w.c.storage
				w.c.storage = (&grantFaultStorage{inner: base, mode: mode}).store()

				_, err := w.reauth(t, context.Background(), &a.ID)
				w.c.storage = base

				require.ErrorIs(t, err, ErrLoginPostVerdict)
				assert.Equal(t, []uint{earlier}, w.liveReauthGrants(t),
					"only this attempt's grant is consumed: the earlier delivered one stays live")
				assert.True(t, w.stamped(t, a.ID), "a stamp from before the attempt is not this attempt's to clear")
				assert.Empty(t, auditDescriptions(t, w.db, stampClearedEvent))
				assert.Len(t, auditDescriptions(t, w.db, grantRevokedEvent), 1)
			})
		}
		t.Run("nothing-landed", func(t *testing.T) {
			w := newReauthWorld(t, mk)
			earlier := w.earlierReauthGrant(t)
			a := w.session(t, nil)
			base := w.c.storage
			w.c.storage = (&grantFaultStorage{inner: base, mode: grantErrorBeforeWrite}).store()

			_, err := w.reauth(t, context.Background(), &a.ID)
			w.c.storage = base

			require.ErrorIs(t, err, ErrLoginPostVerdict)
			assert.Equal(t, []uint{earlier}, w.liveReauthGrants(t), "a write that never landed consumes nothing")
			assert.False(t, w.stamped(t, a.ID))
			assert.Empty(t, auditDescriptions(t, w.db, grantRevokedEvent))
			assert.Empty(t, auditDescriptions(t, w.db, stampClearedEvent))
		})
	})
}
