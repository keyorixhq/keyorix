// change_password_unknown_outcome_revoke_test.go — CHANGEPW-UNKNOWN-REVOKE-1: a
// ChangePassword whose commit acknowledgement was lost and whose read-back could
// not confirm the change answered the retryable 503 of commitOutcomeUnknown and
// returned BEFORE the post-commit revocations. When the commit had landed, the
// sessions were gone (they are deleted in the transaction) but the user's
// personal access tokens and their auth-cache entries survived: a PAT minted from
// a stolen session outlived a compromise-driven password change.
//
// Now the unknown outcome revokes fail-closed: every PAT of the user is revoked
// (with an owed user.credentials_revoked row), and the PAT and session hashes are
// evicted from the auth cache, whether or not the change landed. When it did not
// land, that costs the user a re-login, never a leak. The answer is still the 503.
//
// Each case runs on SQLite and on PostgreSQL (skipped without KEYORIX_TEST_PG_DSN).
// The fault doubles are the generated faultstorage wrapper and the storeHooks
// double (neither embeds storage.Storage).
package core

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	unknownRevokePATHash     = "pw-unknown-revoke-pat-hash"
	unknownRevokeSessionHash = "pw-unknown-revoke-other-session"
)

// pwUnknownLanded commits the change and reports a failure (WithTransaction#2:
// #1 is the fail-closed lock recheck the fixtures' lockout policy turns on), and
// fails the read-back (GetUser#2: #1 is ChangePassword's own read of the user).
func pwUnknownLanded(inner storage.Storage) (storage.Storage, func() bool) {
	readBack := faultstorage.NewFaultyStorage(inner, &faultstorage.FaultSpec{
		Method: "GetUser", NthCall: 2, Kind: faultstorage.KindError, Err: errors.New("injected: read-back failed"),
	})
	tx := faultstorage.NewFaultyStorage(readBack, &faultstorage.FaultSpec{
		Method: "WithTransaction", NthCall: 2, Kind: faultstorage.KindEffectThenError, Err: errors.New("injected: commit acknowledgement lost"),
	})
	return tx, func() bool { return tx.Fired() && readBack.Fired() }
}

// pwUnknownRolledBack runs the change's transaction (WithTransaction#2) to its
// end, then rolls it back and reports a failure: the read-back sees the old hash,
// so the outcome is unknown although nothing landed.
func pwUnknownRolledBack(inner storage.Storage) (storage.Storage, func() bool) {
	var calls atomic.Int32
	var fired atomic.Bool
	s := hooked(inner, &storeHooks{WithTransaction: func(next storage.Storage, ctx context.Context, fn func(storage.Storage) error) error {
		if calls.Add(1) != 2 {
			return next.WithTransaction(ctx, fn)
		}
		return next.WithTransaction(ctx, func(tx storage.Storage) error {
			if err := fn(tx); err != nil {
				return err
			}
			fired.Store(true)
			return errors.New("injected: commit failed after the change asked to commit")
		})
	}})
	return s, fired.Load
}

// pwConfirmedLanded commits the change and reports a failure; the read-back
// confirms it, so the change is delivered.
func pwConfirmedLanded(inner storage.Storage) (storage.Storage, func() bool) {
	tx := faultstorage.NewFaultyStorage(inner, &faultstorage.FaultSpec{
		Method: "WithTransaction", NthCall: 2, Kind: faultstorage.KindEffectThenError, Err: errors.New("injected: commit acknowledgement lost"),
	})
	return tx, tx.Fired
}

type evictedHashes struct {
	mu     sync.Mutex
	hashes []string
}

func (e *evictedHashes) add(h string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hashes = append(e.hashes, h)
}

func (e *evictedHashes) has(h string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Contains(e.hashes, h)
}

func patRevoked(t *testing.T, db *gorm.DB) bool {
	t.Helper()
	var p models.PersonalAccessToken
	require.NoError(t, db.Where("token_hash = ?", unknownRevokePATHash).First(&p).Error)
	return p.Revoked
}

// credentialsRevokedRows counts the user.credentials_revoked rows written or still
// owed (pending) for the revocation.
func credentialsRevokedRows(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var written, owed int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", EventUserCredentialsRevoked).Count(&written).Error)
	require.NoError(t, db.Model(&models.PendingAuditEvent{}).Where("event_type = ?", EventUserCredentialsRevoked).Count(&owed).Error)
	return written + owed
}

func TestChangePassword_CommitOutcomeUnknown_RevokesPATsAndEvicts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arm     func(storage.Storage) (storage.Storage, func() bool)
		landed  bool
		unknown bool
	}{
		{"landed-read-back-failed", pwUnknownLanded, true, true},
		{"rolled-back", pwUnknownRolledBack, false, true},
		{"confirmed-delivered", pwConfirmedLanded, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentPasswordBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
				ctx := context.Background()
				exp := time.Now().Add(time.Hour)
				require.NoError(t, db.Create(&models.Session{UserID: 1, SessionToken: unknownRevokeSessionHash, ExpiresAt: &exp}).Error)
				require.NoError(t, db.Create(&models.PersonalAccessToken{UserID: 1, Name: "minted-from-stolen-session",
					TokenHash: unknownRevokePATHash, TokenPrefix: "kx_pat_unk"}).Error)
				evicted := &evictedHashes{}
				c.SetTokenCacheInvalidator(evicted.add)
				faulty, fired := tc.arm(c.storage)
				c.storage = faulty
				fwd := &eventTypeForwarder{}
				c.auditForwarder = fwd

				err := c.ChangePassword(ctx, 1, curPwOld, curPwNew, "")
				require.True(t, fired(), "premise: the change's transaction (and read-back) were faulted")
				if tc.unknown {
					require.ErrorIs(t, err, ErrStorageReadUnavailable, "an unknown commit outcome stays the retryable 503")
					assert.Equal(t, StorageReadUnavailableMessage, err.Error(), "the fixed text, which does not claim nothing changed")
					assert.Empty(t, filterTypes(fwd.types, "auth.password_changed"), "nothing is forwarded for a change not known to have committed")
					assert.EqualValues(t, 1, credentialsRevokedRows(t, db), "the fail-closed revocation has its own audit row")
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, tc.landed, passwordIs(t, db, curPwNew), "premise: whether the change landed")

				assert.True(t, patRevoked(t, db), "a PAT minted from a stolen session never outlives the password change")
				assert.True(t, evicted.has(unknownRevokePATHash), "the PAT's auth-cache entry is evicted")
				if tc.landed {
					assert.EqualValues(t, 0, otherSessions(t, db), "the session purge committed with the change")
				}
				assert.True(t, evicted.has(unknownRevokeSessionHash), "the other session's auth-cache entry is evicted")
			})
		})
	}
}

// The PAT revocation on the unknown outcome fails (error or panic) too: still the 503, the failure
// is loud (EventPasswordChangePATRevokeFailed) and the user's whole auth cache is
// evicted, so a cached PAT is re-validated against storage on its next use.
func TestChangePassword_CommitOutcomeUnknown_RevokeFailsIsLoudAndSweepsCache(t *testing.T) {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
		t.Run(kind.String(), func(t *testing.T) {
			revokeFailsIsLoud(t, kind)
		})
	}
}

func revokeFailsIsLoud(t *testing.T, kind faultstorage.FaultKind) {
	currentPasswordBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB) {
		ctx := context.Background()
		require.NoError(t, db.Create(&models.PersonalAccessToken{UserID: 1, Name: "minted-from-stolen-session",
			TokenHash: unknownRevokePATHash, TokenPrefix: "kx_pat_unk"}).Error)
		var swept []uint
		c.SetUserTokenCacheEvictor(func(uid uint) { swept = append(swept, uid) })
		faulty, fired := pwUnknownLanded(c.storage)
		revoke := faultstorage.NewFaultyStorage(faulty, &faultstorage.FaultSpec{
			Method: "RevokeAllPersonalAccessTokensForUser", NthCall: 1, Kind: kind, Err: errors.New("injected: PAT revoke failed"),
		})
		c.storage = revoke

		err := c.ChangePassword(ctx, 1, curPwOld, curPwNew, "")
		require.True(t, fired() && revoke.Fired(), "premise: commit, read-back and PAT revocation were faulted")
		require.ErrorIs(t, err, ErrStorageReadUnavailable, "still the retryable 503")
		assert.False(t, patRevoked(t, db), "premise: the revocation did not happen")
		assert.Contains(t, swept, uint(1), "the user's whole auth cache is evicted")
		var n int64
		require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", EventPasswordChangePATRevokeFailed).Count(&n).Error)
		assert.EqualValues(t, 1, n, "the failed revocation is audited for operator follow-up")
	})
}
