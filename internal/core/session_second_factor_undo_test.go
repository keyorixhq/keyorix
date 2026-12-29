package core

// session_second_factor_undo_test.go — a confirm refused after its write landed
// (a lost commit acknowledgement, a panic after the commit) leaves the session as
// it was before the attempt: the stamp it set is cleared, its owed row ends the
// trail, and the auth cache is evicted after the clear. A stamp the session
// carried before the attempt survives the refusal (a failed undo:
// session_second_factor_undo_failure_test.go). TOTP step-up, on file-backed
// SQLite and Postgres (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// stampClearedEvent pins the wire name of EventUndeliveredSessionStampCleared;
// written out so these tests also build, and fail, on a tree without the fix.
const stampClearedEvent = "auth.undelivered_session_second_factor_cleared"

// lastStampEvent is the newest auth.session_second_factor_* row of the trail.
func lastStampEvent(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var ev models.AuditEvent
	err := db.Where("event_type IN ?", []string{EventSessionSecondFactorConfirmed, stampClearedEvent}).
		Order("id DESC").First(&ev).Error
	require.NoError(t, err)
	return ev.EventType
}

// storedTokenHash is the session's stored token hash, the auth-cache key.
func storedTokenHash(t *testing.T, db *gorm.DB, id uint) string {
	t.Helper()
	var s models.Session
	require.NoError(t, db.First(&s, id).Error)
	return s.SessionToken
}

// evictions records the auth-cache keys the core clears.
func evictions(c *KeyorixCore) *[]string {
	var got []string
	c.SetTokenCacheClearer(func(h string) { got = append(got, h) })
	return &got
}

func TestConfirmSecondFactor_RefusedStepUpWhoseWriteLandedLeavesNoStamp(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		for name, mode := range map[string]grantFaultMode{
			"error-after-commit":         grantErrorAfterCommit,
			"error-after-commit-lost-id": grantErrorAfterCommitCopy,
			"panic-after-commit":         grantPanicAfterCommit,
		} {
			t.Run(name, func(t *testing.T) {
				w := newConfirmWorld(t, mk)
				require.NoError(t, w.db.AutoMigrate(&models.PendingAuditEvent{}))
				a := w.session(t, nil)
				evicted := evictions(w.c)
				base := w.c.storage
				w.c.storage = (&grantFaultStorage{inner: base, mode: mode}).store()

				stamped, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, totpAt(t, w.secret, w.fixed))
				w.c.storage = base

				require.ErrorIs(t, err, ErrLoginPostVerdict, "refused like a wrong code")
				assert.False(t, stamped)
				assert.False(t, w.stamped(t, a.ID), "the refused step-up must leave the session unstamped, as it was")
				assert.False(t, w.liveGrant(t), "and no grant")
				assert.Len(t, auditDescriptions(t, w.db, EventSessionSecondFactorConfirmed), 1, "the landed stamp's row stays: the log is append-only")
				assert.Len(t, auditDescriptions(t, w.db, stampClearedEvent), 1)
				assert.Equal(t, stampClearedEvent, lastStampEvent(t, w.db),
					"the trail of a refused step-up must not end with second factor confirmed")
				assert.Zero(t, auditCount(t, w.db, "auth.undelivered_session_second_factor_unresolved"))
				assert.Contains(t, *evicted, storedTokenHash(t, w.db, a.ID), "the auth cache is evicted after the clear")

				facts, err := w.c.ResolveSessionAuthFacts(context.Background(), 1, a.SessionToken, "grpc")
				require.NoError(t, err)
				assert.False(t, facts.SecondFactor, "neither transport sees a confirmed session")
			})
		}
	})
}

func TestConfirmSecondFactor_RefusedStepUpKeepsAnEarlierStamp(t *testing.T) {
	forMFAParityBackends(t, func(t *testing.T, mk mfaCoreFactory) {
		t.Run("login-stamped", func(t *testing.T) {
			w := newConfirmWorld(t, mk)
			a := w.session(t, map[string]any{"second_factor": true})
			base := w.c.storage
			w.c.storage = (&grantFaultStorage{inner: base, mode: grantErrorAfterCommit}).store()
			_, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, totpAt(t, w.secret, w.fixed))
			w.c.storage = base

			require.ErrorIs(t, err, ErrLoginPostVerdict)
			assert.True(t, w.stamped(t, a.ID), "a stamp the login set is not this attempt's to clear")
			assert.Empty(t, auditDescriptions(t, w.db, stampClearedEvent))
		})
		t.Run("earlier-stepup-stamped", func(t *testing.T) {
			w := newConfirmWorld(t, mk)
			a := w.session(t, nil)
			_, err := w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, totpAt(t, w.secret, w.fixed))
			require.NoError(t, err)
			require.True(t, w.stamped(t, a.ID))

			later := w.fixed.Add(2 * time.Minute)
			w.c.now = func() time.Time { return later }
			base := w.c.storage
			w.c.storage = (&grantFaultStorage{inner: base, mode: grantErrorAfterCommit}).store()
			_, err = w.c.VerifyMFAStepUpForSession(context.Background(), 1, &a.ID, totpAt(t, w.secret, later))
			w.c.storage = base

			require.ErrorIs(t, err, ErrLoginPostVerdict)
			assert.True(t, w.stamped(t, a.ID), "the earlier step-up's stamp survives the refused later one")
			assert.Empty(t, auditDescriptions(t, w.db, stampClearedEvent))
			assert.Equal(t, EventSessionSecondFactorConfirmed, lastStampEvent(t, w.db))
		})
	})
}
