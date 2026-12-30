package admin

// CSRF-KEYRING-ROTATE-1: `keyorix-server admin csrf rotate-keyring`. Every test
// drives the command through Execute, the entry the binary uses, against a real
// migrated database (SQLite, and PostgreSQL with KEYORIX_TEST_PG_DSN); the
// audit outage is a trigger in the database (setAuditOutage).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/middleware"
	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
)

// runCSRFRotate runs the command through Execute and returns its exit code and
// output.
func runCSRFRotate(t *testing.T, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	oldConfirm, oldDry := csrfRotateKeyringConfirm, csrfRotateKeyringDryRun
	csrfRotateKeyringConfirm, csrfRotateKeyringDryRun = false, false // cobra keeps a flag's value between Execute calls
	t.Cleanup(func() { csrfRotateKeyringConfirm, csrfRotateKeyringDryRun = oldConfirm, oldDry })
	args := append([]string{"csrf", "rotate-keyring", "--config", configPathFlag}, extra...)
	stderr = captureStderr(t, func() {
		stdout, _ = captureStdout(t, func() error {
			code = Execute(args)
			return nil
		})
	})
	return code, stdout, stderr
}

// storedCSRFRing reads the ring row; found is false when there is none.
func storedCSRFRing(t *testing.T, cfg *config.Config) (raw string, ring *csrfguard.Keyring) {
	t.Helper()
	require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
		v, found, err := store.GetSystemMetadata(context.Background(), middleware.CSRFKeyringMetadataKey)
		require.NoError(t, err)
		if found {
			raw = v
			ring, err = csrfguard.ParseKeyring(v)
			require.NoError(t, err)
		}
		return nil
	}))
	return raw, ring
}

// seedCSRFRing creates the one-key ring a server's first request creates.
func seedCSRFRing(t *testing.T, cfg *config.Config) *csrfguard.Keyring {
	t.Helper()
	var ring *csrfguard.Keyring
	require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
		var err error
		ring, err = middleware.LoadCSRFKeyring(context.Background(), store)
		return err
	}))
	return ring
}

// keyBytesOf returns the base64 key strings stored in a ring row.
func keyBytesOf(t *testing.T, raw string) []string {
	t.Helper()
	var doc struct {
		Keys []struct {
			Key string `json:"key"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &doc))
	var out []string
	for _, k := range doc.Keys {
		require.NotEmpty(t, k.Key)
		out = append(out, k.Key)
	}
	return out
}

func TestCSRFRotateKeyring_RequiresConfirm(t *testing.T) {
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		seedRaw, _ := storedCSRFRing(t, cfg)
		require.Empty(t, seedRaw)
		seedCSRFRing(t, cfg)
		before, _ := storedCSRFRing(t, cfg)

		code, out, stderr := runCSRFRotate(t)
		require.NotZero(t, code, "stdout:\n%s", out)
		require.Contains(t, stderr, "--confirm")
		after, _ := storedCSRFRing(t, cfg)
		require.Equal(t, before, after, "a refused rotation changes nothing")
		require.Zero(t, auditOutageCount(t, cfg, csrfRotateKeyringEventType))
	})
}

func TestCSRFRotateKeyring_DryRunChangesNothing(t *testing.T) {
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		seedCSRFRing(t, cfg)
		before, _ := storedCSRFRing(t, cfg)

		code, out, stderr := runCSRFRotate(t, "--dry-run")
		require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
		require.Contains(t, out, "dry run, nothing changed")
		after, _ := storedCSRFRing(t, cfg)
		require.Equal(t, before, after)
		require.Zero(t, auditOutageCount(t, cfg, csrfRotateKeyringEventType), "--dry-run writes no audit event")
	})
}

// An audit outage refuses the rotation with the stored ring byte-identical; the
// same command succeeds once the outage ends.
func TestCSRFRotateKeyring_AuditOutage_LeavesRowUnchanged(t *testing.T) {
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		seedCSRFRing(t, cfg)
		before, _ := storedCSRFRing(t, cfg)
		withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, csrfRotateKeyringEventType) })

		code, out, stderr := runCSRFRotate(t, "--confirm")
		require.NotZero(t, code, "rotation must fail when its audit row cannot be written; stdout:\n%s", out)
		require.Contains(t, stderr, "nothing was changed")
		require.NotContains(t, out, "new current CSRF key id")
		after, _ := storedCSRFRing(t, cfg)
		require.Equal(t, before, after, "the ring moved without an audit row")
		require.Zero(t, auditOutageCount(t, cfg, csrfRotateKeyringEventType))

		withConfigDB(t, cfg, func(db *gorm.DB) { clearAuditOutage(t, db) })
		code, out, stderr = runCSRFRotate(t, "--confirm")
		require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
		moved, _ := storedCSRFRing(t, cfg)
		require.NotEqual(t, before, moved)
		require.Equal(t, int64(1), auditOutageCount(t, cfg, csrfRotateKeyringEventType))
	})
}

// A first rotation keeps the old key as the previous one; a second drops it.
func TestCSRFRotateKeyring_SecondRotationDropsOldest(t *testing.T) {
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		first := seedCSRFRing(t, cfg)
		const session = "session-cookie-value"
		tokenFirst := first.Token(session)

		code, out, stderr := runCSRFRotate(t, "--confirm")
		require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
		_, second := storedCSRFRing(t, cfg)
		require.Equal(t, 2, second.Len())
		require.NotEqual(t, first.CurrentKeyID(), second.CurrentKeyID())
		require.Contains(t, out, "new current CSRF key id: "+second.CurrentKeyID())
		ok, current := second.Verify(session, tokenFirst)
		require.True(t, ok, "the previous key still verifies")
		require.False(t, current)
		tokenSecond := second.Token(session)

		code, out, stderr = runCSRFRotate(t, "--confirm")
		require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
		_, third := storedCSRFRing(t, cfg)
		require.Equal(t, 2, third.Len(), "the ring is capped at two keys")
		require.Contains(t, out, "new current CSRF key id: "+third.CurrentKeyID())
		ok, _ = third.Verify(session, tokenFirst)
		require.False(t, ok, "the oldest key was dropped")
		ok, current = third.Verify(session, tokenSecond)
		require.True(t, ok)
		require.False(t, current)
		require.Equal(t, int64(2), auditOutageCount(t, cfg, csrfRotateKeyringEventType))
	})
}

// A token minted under the key a rotation replaced still passes on a replica
// restarted after it, and the replica's IssueCookie hands out a token under the
// new current key; a replica not restarted keeps its old ring (the documented
// limit).
func TestCSRFRotateKeyring_PreviousKeyTokenVerifiesAndIsRefreshed(t *testing.T) {
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		const session = "session-cookie-value"
		var oldReplica *middleware.CSRFProtection
		var oldToken string
		require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
			oldReplica = middleware.NewCSRFProtection(store, false)
			oldToken = cookieAfterRequest(t, oldReplica, session, "")
			return nil
		}))
		require.NotEmpty(t, oldToken)

		code, out, stderr := runCSRFRotate(t, "--confirm")
		require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
		_, rotated := storedCSRFRing(t, cfg)
		require.NotEmpty(t, rotated.CurrentKeyID())

		require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
			restarted := middleware.NewCSRFProtection(store, false)
			fresh := cookieAfterRequest(t, restarted, session, oldToken)
			require.NotEmpty(t, fresh, "a token of the previous key is refreshed")
			require.NotEqual(t, oldToken, fresh)
			require.Equal(t, rotated.Token(session), fresh, "the refreshed token is minted under the new current key")
			ok, current := rotated.Verify(session, oldToken)
			require.True(t, ok, "the old token still verifies")
			require.False(t, current)
			// The refreshed token needs no further refresh.
			require.Empty(t, cookieAfterRequest(t, restarted, session, fresh))
			return nil
		}))
	})
}

// cookieAfterRequest sends a GET with the session cookie (and csrfToken as the
// csrf_token cookie when not empty) through p.IssueCookie and returns the
// csrf_token the response set, or "" if it set none.
func cookieAfterRequest(t *testing.T, p *middleware.CSRFProtection, session, csrfToken string) string {
	t.Helper()
	h := p.IssueCookie(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: middleware.SessionCookieName, Value: session})
	if csrfToken != "" {
		req.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: csrfToken})
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	for _, c := range rr.Result().Cookies() {
		if c.Name == middleware.CSRFCookieName {
			return c.Value
		}
	}
	return ""
}

// Neither the console output, the error text nor any audit row of a rotation
// (or of its dry run, or of a refused one) contains key bytes.
func TestCSRFRotateKeyring_NoKeyMaterialInOutputOrAudit(t *testing.T) {
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		seedCSRFRing(t, cfg)
		var seen strings.Builder
		var keys []string
		collect := func() {
			raw, _ := storedCSRFRing(t, cfg)
			keys = append(keys, keyBytesOf(t, raw)...)
		}
		collect()
		for _, extra := range [][]string{nil, {"--dry-run"}, {"--confirm"}, {"--confirm"}} {
			code, out, stderr := runCSRFRotate(t, extra...)
			_ = code
			seen.WriteString(out)
			seen.WriteString(stderr)
			collect()
		}
		withConfigDB(t, cfg, func(db *gorm.DB) {
			var evs []models.AuditEvent
			require.NoError(t, db.Find(&evs).Error)
			for _, ev := range evs {
				seen.WriteString(ev.EventType + " " + ev.Description + "\n")
			}
		})
		require.Len(t, keys, 1+1+1+2+2, "the keys of every stage of the ring were collected")
		for _, k := range keys {
			assert.NotContains(t, seen.String(), k, "key material reached an output or audit row")
		}
		assert.Contains(t, seen.String(), csrfRotateKeyringEventType, "control: the audit rows were scanned")
	})
}

// A stored row that does not parse is refused before any audit row, row intact.
func TestCSRFRotateKeyring_DamagedRowRefusedUntouched(t *testing.T) {
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
			ok, err := store.CompareAndSetSystemMetadata(context.Background(), middleware.CSRFKeyringMetadataKey, "", false, "not json")
			require.NoError(t, err)
			require.True(t, ok)
			return nil
		}))
		code, out, stderr := runCSRFRotate(t, "--confirm")
		require.NotZero(t, code, "stdout:\n%s", out)
		require.Contains(t, stderr, "cannot be read")
		require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
			v, found, err := store.GetSystemMetadata(context.Background(), middleware.CSRFKeyringMetadataKey)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, "not json", v, "a damaged row is never overwritten")
			return nil
		}))
		require.Zero(t, auditOutageCount(t, cfg, csrfRotateKeyringEventType))
		require.Zero(t, auditOutageCount(t, cfg, csrfRotateKeyringEventType+"_failed"))
	})
}

// With no ring stored yet the command creates one (a fresh install nobody has
// signed in to), instead of failing.
func TestCSRFRotateKeyring_NoRingYetCreatesOne(t *testing.T) {
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		raw, _ := storedCSRFRing(t, cfg)
		require.Empty(t, raw)
		code, out, stderr := runCSRFRotate(t, "--confirm")
		require.Zero(t, code, "stdout:\n%s\nstderr:\n%s", out, stderr)
		_, ring := storedCSRFRing(t, cfg)
		require.NotNil(t, ring)
		require.Equal(t, 1, ring.Len())
		require.Contains(t, out, "new current CSRF key id: "+ring.CurrentKeyID())
	})
}
