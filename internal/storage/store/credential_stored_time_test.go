package store

// #5320 (SQLITE-FIDELITY-1): a credential time stored in an unnamed fixed zone
// (an RFC3339 "+02:00" offset, as a release before SQLITE-UTC-NOWFUNC-1 wrote
// it) comes back from the production SQLite driver as text. Every credential
// lookup must decode it to the same instant, and must still fail on a value
// that is not a time. Runs on the production dialect (modernc) and, with
// KEYORIX_TEST_PG_DSN, on Postgres, where the planted value is a timestamptz.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// legacyZone is the zone time.Parse gives an RFC3339 "+02:00" offset: no name.
var legacyZone = time.FixedZone("", 2*3600)

// legacyAt is a credential time as a pre-fix release stored it.
var legacyAt = time.Date(2031, 5, 6, 7, 8, 9, 123456000, legacyZone)

// plantLegacyTimes rewrites the given time columns of one row to legacyAt,
// bound as a zoned time.Time so the driver stores it the way the old writer did
// (Exec runs no BeforeSave hook and no UTC conversion).
func plantLegacyTimes(t *testing.T, ls *LocalStorage, table string, id uint, cols ...string) {
	t.Helper()
	for _, col := range cols {
		require.NoError(t, ls.db.Exec("UPDATE "+table+" SET "+col+" = ? WHERE id = ?", legacyAt, id).Error)
	}
}

func requireInstant(t *testing.T, got *time.Time, what string) {
	t.Helper()
	require.NotNil(t, got, what)
	require.Truef(t, got.Equal(legacyAt), "%s: got %v, want instant %v", what, got, legacyAt)
}

func TestCredentialLookup_LegacyZonedTimesDecodeToSameInstant(t *testing.T) {
	for _, backend := range principalPermBackends(t) {
		t.Run(backend, func(t *testing.T) {
			ls, _ := newPrincipalPermStorage(t, backend)
			require.NoError(t, ls.db.AutoMigrate(&models.MachineIdentityCredential{}, &models.PersonalAccessToken{}, &models.Session{}))
			w := ppWorld{t: t, ls: ls}
			ctx := context.Background()
			uid := w.user()

			patHash := w.name("pat-hash")
			pat := &models.PersonalAccessToken{UserID: uid, Name: patHash, TokenHash: patHash, TokenPrefix: "kx_pat_"}
			require.NoError(t, ls.db.Create(pat).Error)
			plantLegacyTimes(t, ls, "personal_access_tokens", pat.ID, "expires_at", "last_used_at", "created_at")

			gotPAT, err := ls.GetPersonalAccessTokenByHash(ctx, patHash)
			require.NoError(t, err)
			requireInstant(t, gotPAT.ExpiresAt, "PAT by hash expires_at")
			requireInstant(t, gotPAT.LastUsedAt, "PAT by hash last_used_at")
			requireInstant(t, &gotPAT.CreatedAt, "PAT by hash created_at")
			gotPAT, _, err = ls.GetPersonalAccessTokenWithOwnerByHash(ctx, patHash)
			require.NoError(t, err)
			requireInstant(t, gotPAT.ExpiresAt, "PAT with owner expires_at")
			pats, err := ls.ListPersonalAccessTokensByUser(ctx, uid)
			require.NoError(t, err, "one legacy row must not fail the whole list")
			require.Len(t, pats, 1)
			requireInstant(t, pats[0].ExpiresAt, "PAT list expires_at")

			sessToken := w.name("session-token")
			sess := &models.Session{UserID: uid, SessionToken: hashSessionToken(sessToken)}
			require.NoError(t, ls.db.Create(sess).Error)
			plantLegacyTimes(t, ls, "sessions", sess.ID, "expires_at", "absolute_expires_at", "last_seen_at")
			gotSess, err := ls.GetSession(ctx, sessToken)
			require.NoError(t, err)
			requireInstant(t, gotSess.ExpiresAt, "session expires_at")
			requireInstant(t, gotSess.AbsoluteExpiresAt, "session absolute_expires_at")
			requireInstant(t, gotSess.LastSeenAt, "session last_seen_at")
			gotSess, err = ls.GetSessionAny(ctx, sessToken)
			require.NoError(t, err)
			requireInstant(t, gotSess.ExpiresAt, "session (any) expires_at")
			gotSess, err = ls.GetSessionByID(ctx, sess.ID)
			require.NoError(t, err)
			requireInstant(t, gotSess.AbsoluteExpiresAt, "session by id absolute_expires_at")
			live, err := ls.GetSessionAuthLiveness(ctx, uid, sess.ID)
			require.NoError(t, err)
			require.NotNil(t, live)

			mid := w.machine(w.project())
			credHash := w.name("cred-hash")
			cred := &models.MachineIdentityCredential{MachineIdentityID: mid, Name: credHash, TokenHash: credHash, TokenPrefix: "kx_", Classification: "internal"}
			require.NoError(t, ls.db.Create(cred).Error)
			plantLegacyTimes(t, ls, "machine_identity_credentials", cred.ID, "expires_at", "last_used_at", "created_at")
			gotCred, err := ls.GetMachineIdentityCredentialByHash(ctx, credHash)
			require.NoError(t, err)
			requireInstant(t, gotCred.ExpiresAt, "machine credential by hash expires_at")
			gotCred, _, handled, err := ls.getMachineIdentityCredentialWithIdentityStateByHashRaw(ctx, credHash)
			require.True(t, handled)
			require.NoError(t, err)
			requireInstant(t, gotCred.ExpiresAt, "machine credential raw expires_at")
			requireInstant(t, gotCred.LastUsedAt, "machine credential raw last_used_at")
			requireInstant(t, &gotCred.CreatedAt, "machine credential raw created_at")
			gotCred, _, err = ls.GetMachineIdentityCredentialWithIdentityStateByHash(ctx, credHash)
			require.NoError(t, err)
			requireInstant(t, gotCred.ExpiresAt, "machine credential with state expires_at")
			creds, err := ls.ListMachineIdentityCredentials(ctx, mid)
			require.NoError(t, err)
			require.Len(t, creds, 1)
			requireInstant(t, creds[0].ExpiresAt, "machine credential list expires_at")
		})
	}
}

// A stored expiry that is not a time fails the lookup (the caller denies); it
// never reads back as "no expiry". SQLite only: Postgres refuses the value at
// write time.
func TestCredentialLookup_UnparseableStoredExpiryFailsClosed(t *testing.T) {
	ls, _ := newPrincipalPermStorage(t, "sqlite")
	require.NoError(t, ls.db.AutoMigrate(&models.MachineIdentityCredential{}, &models.PersonalAccessToken{}, &models.Session{}))
	w := ppWorld{t: t, ls: ls}
	ctx := context.Background()
	uid := w.user()

	patHash := w.name("pat-hash")
	pat := &models.PersonalAccessToken{UserID: uid, Name: patHash, TokenHash: patHash, TokenPrefix: "kx_pat_"}
	require.NoError(t, ls.db.Create(pat).Error)
	require.NoError(t, ls.db.Exec("UPDATE personal_access_tokens SET expires_at = 'not-a-time' WHERE id = ?", pat.ID).Error)
	_, err := ls.GetPersonalAccessTokenByHash(ctx, patHash)
	require.Error(t, err)
	_, _, err = ls.GetPersonalAccessTokenWithOwnerByHash(ctx, patHash)
	require.Error(t, err)

	sessToken := w.name("session-token")
	sess := &models.Session{UserID: uid, SessionToken: hashSessionToken(sessToken)}
	require.NoError(t, ls.db.Create(sess).Error)
	require.NoError(t, ls.db.Exec("UPDATE sessions SET absolute_expires_at = 'not-a-time' WHERE id = ?", sess.ID).Error)
	_, err = ls.GetSession(ctx, sessToken)
	require.Error(t, err)

	credHash := w.name("cred-hash")
	cred := &models.MachineIdentityCredential{MachineIdentityID: w.machine(w.project()), Name: credHash, TokenHash: credHash, TokenPrefix: "kx_", Classification: "internal"}
	require.NoError(t, ls.db.Create(cred).Error)
	require.NoError(t, ls.db.Exec("UPDATE machine_identity_credentials SET expires_at = 'not-a-time' WHERE id = ?", cred.ID).Error)
	_, _, handled, err := ls.getMachineIdentityCredentialWithIdentityStateByHashRaw(ctx, credHash)
	require.True(t, handled)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "not-a-time", "the error must not repeat the stored value")
	_, _, err = ls.GetMachineIdentityCredentialWithIdentityStateByHash(ctx, credHash)
	require.Error(t, err)
	_, err = ls.GetMachineIdentityCredentialByHash(ctx, credHash)
	require.Error(t, err)
}
