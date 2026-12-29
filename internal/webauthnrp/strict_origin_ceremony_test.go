package webauthnrp_test

// The strict origin match driven end to end: the relying party built by New,
// exactly as server/wire_webauthn.go builds it, under a real KeyorixCore over
// SQLite, through the exported entry points of all four ceremonies
// (registration, second-factor login, re-authentication, passwordless login).
// A software authenticator signs each response, so the origin in the client
// data is the only thing that differs between the accepted and the refused
// cases: challenge, RP ID hash, flags, signature and credential are genuine.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/webauthnrp"
)

const (
	soRPID   = "localhost"
	soOrigin = "https://localhost"
	// soOriginK is a second configured origin with a 'k', the letter U+212A
	// KELVIN SIGN folds to under Unicode case folding.
	soOriginK  = "https://keyorix.localhost"
	soPassword = "Secret#Passw0rd!"
	soUserID   = uint(1)
	soIP       = "203.0.113.5"
)

// soRefused are client data origins that must be refused: each differs from
// a configured origin (soOrigin, soOriginK) by one thing.
var soRefused = []string{
	"https://localhost/",
	"https://localhost/path",
	"https://user@localhost",
	"https://user:pw@localhost",
	"https://localhost?q",
	"https://localhost#f",
	"https://localhost.",
	"https://localhost:443",
	"https://localhost:8443",
	"http://localhost",
	"https://localhoſt",              // U+017F LATIN SMALL LETTER LONG S for 's'
	"https://\u212Aeyorix.localhost", // U+212A KELVIN SIGN for 'k'
	"https://keyorix.localhost/",
	"https://xn--localhst-9db",
}

// soAccepted are client data origins that must be accepted: the configured
// origin with ASCII letters of scheme and host in another case.
var soAccepted = []string{"https://localhost", "https://localhosT", "HTTPS://LOCALHOST", soOriginK, "https://Keyorix.LocalHost"}

type soAuthenticator struct {
	key    *ecdsa.PrivateKey
	credID []byte
}

func newSOAuthenticator(t *testing.T) *soAuthenticator {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	id := make([]byte, 32)
	_, err = rand.Read(id)
	require.NoError(t, err)
	return &soAuthenticator{key: k, credID: id}
}

func soB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func soAuthData(t *testing.T, flags byte, counter uint32, attested []byte) []byte {
	t.Helper()
	h := sha256.Sum256([]byte(soRPID))
	out := append(append([]byte{}, h[:]...), flags)
	out = binary.BigEndian.AppendUint32(out, counter)
	return append(out, attested...)
}

func soClientData(t *testing.T, typ, challenge, origin string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	require.NoError(t, err)
	return b
}

func soChallenge(t *testing.T, options json.RawMessage) string {
	t.Helper()
	var o struct {
		Challenge string `json:"challenge"`
	}
	require.NoError(t, json.Unmarshal(options, &o))
	require.NotEmpty(t, o.Challenge)
	return o.Challenge
}

// registration is a "none" attestation of a.key for the challenge, from origin.
func (a *soAuthenticator) registration(t *testing.T, challenge, origin string) *protocol.ParsedCredentialCreationData {
	t.Helper()
	raw, err := a.key.PublicKey.Bytes()
	require.NoError(t, err)
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: raw[1:33], -3: raw[33:65]})
	require.NoError(t, err)
	attested := append(append(make([]byte, 16), byte(len(a.credID)>>8), byte(len(a.credID))), a.credID...)
	attested = append(attested, cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": soAuthData(t, 0x45, 0, attested)})
	require.NoError(t, err)
	body, err := json.Marshal(map[string]any{
		"id": soB64(a.credID), "rawId": soB64(a.credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": soB64(soClientData(t, "webauthn.create", challenge, origin)), "attestationObject": soB64(att)},
	})
	require.NoError(t, err)
	p, err := protocol.ParseCredentialCreationResponseBytes(body)
	require.NoError(t, err)
	return p
}

// assertion is a signed assertion by a.key for the challenge, from origin, with
// the given signature counter and the user handle of soUserID.
func (a *soAuthenticator) assertion(t *testing.T, challenge, origin string, counter uint32) *protocol.ParsedCredentialAssertionData {
	t.Helper()
	authData := soAuthData(t, 0x05, counter, nil) // UP | UV
	cd := soClientData(t, "webauthn.get", challenge, origin)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	require.NoError(t, err)
	handle := binary.BigEndian.AppendUint64(nil, uint64(soUserID))
	body, err := json.Marshal(map[string]any{
		"id": soB64(a.credID), "rawId": soB64(a.credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": soB64(cd), "authenticatorData": soB64(authData), "signature": soB64(sig), "userHandle": soB64(handle)},
	})
	require.NoError(t, err)
	p, err := protocol.ParseCredentialRequestResponseBytes(body)
	require.NoError(t, err)
	return p
}

// newSOCore is a core over a fresh SQLite database with user 1 and the relying
// party New builds for the configured origins.
func newSOCore(t *testing.T, configured ...string) (*core.KeyorixCore, *gorm.DB) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.User{}, &models.Session{}, &models.AuditEvent{},
		&models.MFAChallenge{}, &models.MFASecret{}, &models.MFARecoveryCode{},
		&models.WebAuthnCredential{}, &models.WebAuthnSession{}, &models.Notification{},
		&models.MFAStepupToken{}, &models.MFAStepUpGrant{},
		&models.Role{}, &models.Permission{}, &models.UserRole{}, &models.RolePermission{}))
	hash, err := bcrypt.GenerateFromPassword([]byte(soPassword), bcrypt.MinCost)
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.User{ID: soUserID, Username: "alice", UsernameFolded: "alice", Email: "a@b.com", EmailFolded: "a@b.com",
		PasswordHash: string(hash), IsActive: true, AccountState: "active"}).Error)
	if len(configured) == 0 {
		configured = []string{soOrigin, soOriginK}
	}
	rp, err := webauthnrp.New(webauthnrp.Config{RPID: soRPID, RPDisplayName: "Keyorix", RPOrigins: configured})
	require.NoError(t, err)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetWebAuthn(rp)
	return c, db
}

func soCount(t *testing.T, db *gorm.DB, model any, query string, args ...any) int64 {
	t.Helper()
	var n int64
	q := db.Model(model)
	if query != "" {
		q = q.Where(query, args...)
	}
	require.NoError(t, q.Count(&n).Error)
	return n
}

// soStoredCredential is the stored credential's sign count and last use.
func soStoredCredential(t *testing.T, db *gorm.DB) (uint32, bool) {
	t.Helper()
	var row models.WebAuthnCredential
	require.NoError(t, db.Where("user_id = ?", soUserID).First(&row).Error)
	var blob struct {
		Authenticator struct {
			SignCount uint32 `json:"signCount"`
		} `json:"authenticator"`
	}
	require.NoError(t, json.Unmarshal(row.CredentialBlob, &blob))
	return blob.Authenticator.SignCount, row.LastUsedAt != nil
}

// requireLoggableRefusal: the refusal's text, which the handlers log, never
// carries a received non-ASCII or control byte.
func requireLoggableRefusal(t *testing.T, err error) {
	t.Helper()
	for i := 0; i < len(err.Error()); i++ {
		if c := err.Error()[i]; c < 0x20 || c > 0x7e {
			t.Fatalf("refusal text %q carries byte %#x", err.Error(), c)
		}
	}
}

func soRegister(t *testing.T, c *core.KeyorixCore, a *soAuthenticator, origin string) (string, error) {
	t.Helper()
	ctx := context.Background()
	opts, token, err := c.BeginWebAuthnRegistration(ctx, soUserID)
	require.NoError(t, err)
	_, err = c.FinishWebAuthnRegistration(ctx, soUserID, token, "key", soPassword, a.registration(t, soChallenge(t, opts), origin))
	return token, err
}

// soEnrolled is a core with a passkey registered from the configured origin.
func soEnrolled(t *testing.T) (*core.KeyorixCore, *gorm.DB, *soAuthenticator) {
	t.Helper()
	c, db := newSOCore(t)
	a := newSOAuthenticator(t)
	_, err := soRegister(t, c, a, soOrigin)
	require.NoError(t, err)
	return c, db, a
}

func TestStrictOrigin_Registration(t *testing.T) {
	t.Parallel()
	for _, origin := range soRefused {
		t.Run("refused "+origin, func(t *testing.T) {
			t.Parallel()
			c, db := newSOCore(t)
			a := newSOAuthenticator(t)
			token, err := soRegister(t, c, a, origin)
			require.Error(t, err, "registration from %q must be refused", origin)
			require.Contains(t, err.Error(), "failed to verify attestation", "the refusal takes the path of any failed attestation")
			requireLoggableRefusal(t, err)
			require.Zero(t, soCount(t, db, &models.WebAuthnCredential{}, ""), "no passkey may be written")
			require.Zero(t, soCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.registered"))
			require.Equal(t, int64(1), soCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.failed"), "audited as a failed ceremony")
			var u models.User
			require.NoError(t, db.First(&u, soUserID).Error)
			require.False(t, u.WebAuthnEnabled)
			// The ceremony row was spent: the same session with a good origin is refused.
			_, err = c.FinishWebAuthnRegistration(context.Background(), soUserID, token, "key", soPassword, a.registration(t, "AAAA", soOrigin))
			require.ErrorContains(t, err, "invalid or expired registration session")
		})
	}
	for _, origin := range soAccepted {
		t.Run("accepted "+origin, func(t *testing.T) {
			t.Parallel()
			c, db := newSOCore(t)
			_, err := soRegister(t, c, newSOAuthenticator(t), origin)
			require.NoError(t, err)
			require.Equal(t, int64(1), soCount(t, db, &models.WebAuthnCredential{}, ""))
		})
	}
}

func TestStrictOrigin_SecondFactorLogin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	login := func(t *testing.T, c *core.KeyorixCore, a *soAuthenticator, origin string, counter uint32) (string, string, error) {
		t.Helper()
		ch, err := c.CreateMFAChallenge(ctx, soUserID)
		require.NoError(t, err)
		opts, token, err := c.BeginWebAuthnLogin(ctx, ch)
		require.NoError(t, err)
		_, _, _, err = c.FinishWebAuthnLogin(ctx, ch, token, "ua", soIP, a.assertion(t, soChallenge(t, opts), origin, counter))
		return ch, token, err
	}
	for _, origin := range soRefused {
		t.Run("refused "+origin, func(t *testing.T) {
			t.Parallel()
			c, db, a := soEnrolled(t)
			ch, token, err := login(t, c, a, origin, 50)
			require.Error(t, err, "login from %q must be refused", origin)
			require.Contains(t, err.Error(), "assertion verification failed")
			requireLoggableRefusal(t, err)
			require.Zero(t, soCount(t, db, &models.Session{}, ""), "no session may be created")
			require.Zero(t, soCount(t, db, &models.MFAStepUpGrant{}, ""))
			require.Equal(t, int64(1), soCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.failed"))
			count, used := soStoredCredential(t, db)
			require.Zero(t, count, "the refused assertion's counter must not be stored")
			require.False(t, used)
			// Single use: the spent ceremony row cannot be finished again.
			_, _, _, err = c.FinishWebAuthnLogin(ctx, ch, token, "ua", soIP, a.assertion(t, "AAAA", soOrigin, 51))
			require.Error(t, err)
			// The counter did not move to 50: a later genuine login at 1 is no clone.
			_, _, err = login(t, c, a, soOrigin, 1)
			require.NoError(t, err)
			require.Equal(t, int64(1), soCount(t, db, &models.Session{}, ""))
		})
	}
	for _, origin := range soAccepted {
		t.Run("accepted "+origin, func(t *testing.T) {
			t.Parallel()
			c, db, a := soEnrolled(t)
			_, _, err := login(t, c, a, origin, 1)
			require.NoError(t, err)
			require.Equal(t, int64(1), soCount(t, db, &models.Session{}, ""))
		})
	}
}

func TestStrictOrigin_Reauth(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	reauth := func(t *testing.T, c *core.KeyorixCore, a *soAuthenticator, origin string, counter uint32) error {
		t.Helper()
		opts, token, err := c.BeginWebAuthnReauth(ctx, soUserID)
		require.NoError(t, err)
		return c.FinishWebAuthnReauth(ctx, soUserID, token, a.assertion(t, soChallenge(t, opts), origin, counter))
	}
	for _, origin := range soRefused {
		t.Run("refused "+origin, func(t *testing.T) {
			t.Parallel()
			c, db, a := soEnrolled(t)
			// Enrolment's password re-auth already wrote one mfa.reauth_verified row.
			verified := soCount(t, db, &models.AuditEvent{}, "event_type = ?", "mfa.reauth_verified")
			err := reauth(t, c, a, origin, 50)
			require.Error(t, err, "re-authentication from %q must be refused", origin)
			require.Contains(t, err.Error(), "assertion verification failed")
			requireLoggableRefusal(t, err)
			require.Zero(t, soCount(t, db, &models.MFAStepUpGrant{}, ""), "no step-up grant may be issued")
			require.Equal(t, verified, soCount(t, db, &models.AuditEvent{}, "event_type = ?", "mfa.reauth_verified"))
			require.Equal(t, int64(1), soCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.failed"))
			count, used := soStoredCredential(t, db)
			require.Zero(t, count)
			require.False(t, used)
			require.NoError(t, reauth(t, c, a, soOrigin, 1), "the counter did not move: a genuine re-auth at 1 passes")
			require.Equal(t, int64(1), soCount(t, db, &models.MFAStepUpGrant{}, ""))
		})
	}
	for _, origin := range soAccepted {
		t.Run("accepted "+origin, func(t *testing.T) {
			t.Parallel()
			c, db, a := soEnrolled(t)
			require.NoError(t, reauth(t, c, a, origin, 1))
			require.Equal(t, int64(1), soCount(t, db, &models.MFAStepUpGrant{}, ""))
		})
	}
}

func TestStrictOrigin_PasswordlessLogin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	login := func(t *testing.T, c *core.KeyorixCore, a *soAuthenticator, origin string, counter uint32) (string, error) {
		t.Helper()
		opts, token, err := c.BeginWebAuthnPasswordlessLogin(ctx)
		require.NoError(t, err)
		_, _, _, err = c.FinishWebAuthnPasswordlessLogin(ctx, token, "ua", soIP, a.assertion(t, soChallenge(t, opts), origin, counter))
		return token, err
	}
	for _, origin := range soRefused {
		t.Run("refused "+origin, func(t *testing.T) {
			t.Parallel()
			c, db, a := soEnrolled(t)
			token, err := login(t, c, a, origin, 50)
			require.Error(t, err, "passwordless login from %q must be refused", origin)
			require.Contains(t, err.Error(), "assertion verification failed")
			requireLoggableRefusal(t, err)
			require.Zero(t, soCount(t, db, &models.Session{}, ""), "no session may be created")
			require.Zero(t, soCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.passwordless_login"))
			require.Equal(t, int64(1), soCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.failed"))
			count, used := soStoredCredential(t, db)
			require.Zero(t, count)
			require.False(t, used)
			_, _, _, err = c.FinishWebAuthnPasswordlessLogin(ctx, token, "ua", soIP, a.assertion(t, "AAAA", soOrigin, 51))
			require.ErrorContains(t, err, "invalid or expired webauthn session")
			_, err = login(t, c, a, soOrigin, 1)
			require.NoError(t, err)
			require.Equal(t, int64(1), soCount(t, db, &models.Session{}, ""))
		})
	}
	for _, origin := range soAccepted {
		t.Run("accepted "+origin, func(t *testing.T) {
			t.Parallel()
			c, db, a := soEnrolled(t)
			_, err := login(t, c, a, origin, 1)
			require.NoError(t, err)
			require.Equal(t, int64(1), soCount(t, db, &models.Session{}, ""))
		})
	}
}

// TestStrictOrigin_ConfiguredFormsKeepWorking: an rp_origins entry written
// with a trailing slash, an upper-case host or the default port still lets the
// browser's origin through after the upgrade, and still refuses the forms.
func TestStrictOrigin_ConfiguredFormsKeepWorking(t *testing.T) {
	t.Parallel()
	for _, configured := range []string{"https://LocalHost/", "HTTPS://localhost:443", "https://localhost:443/"} {
		t.Run(configured, func(t *testing.T) {
			t.Parallel()
			c, db := newSOCore(t, configured)
			_, err := soRegister(t, c, newSOAuthenticator(t), "https://localhost/")
			require.Error(t, err, "a configured trailing slash must not let a received path through")
			_, err = soRegister(t, c, newSOAuthenticator(t), "https://localhost:443")
			require.Error(t, err, "a configured default port must not let a received default port through")
			_, err = soRegister(t, c, newSOAuthenticator(t), soOrigin)
			require.NoError(t, err)
			require.Equal(t, int64(1), soCount(t, db, &models.WebAuthnCredential{}, ""))
		})
	}
}

// TestStrictOrigin_RefusalIsLikeAnyFailedCeremony: a form only the strict match
// refuses and a form the verification refused before it leave the same trace:
// the same error prefix and the same single webauthn.failed row.
func TestStrictOrigin_RefusalIsLikeAnyFailedCeremony(t *testing.T) {
	t.Parallel()
	trace := func(origin string) (string, int64) {
		c, db := newSOCore(t)
		_, err := soRegister(t, c, newSOAuthenticator(t), origin)
		require.Error(t, err)
		prefix, _, _ := strings.Cut(err.Error(), ":")
		var rows []models.AuditEvent
		require.NoError(t, db.Order("id").Find(&rows).Error)
		kinds := make([]string, 0, len(rows))
		for _, r := range rows {
			kinds = append(kinds, r.EventType)
		}
		return prefix + " | " + strings.Join(kinds, ","), soCount(t, db, &models.AuditEvent{}, "event_type = ?", "webauthn.failed")
	}
	strict, strictFailed := trace("https://localhost/path")
	other, otherFailed := trace("https://localhost:8443")
	require.Equal(t, other, strict)
	require.Equal(t, otherFailed, strictFailed)
	require.Equal(t, int64(1), strictFailed)
}
