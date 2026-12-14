// login_audit_refusal_identical_response_test.go — AUTH-OUTAGE-DEC-1 item 1 (#5098):
// a login completed by a CORRECT second factor (TOTP code, recovery code, WebAuthn assertion) or
// by a passkey alone, whose login audit row the audit log then refuses, must answer
// exactly like a WRONG factor: same status (401, not 503 audit_unavailable), same
// body bytes, same headers, and the same lockout cost (#2740 option C, #2894). A
// distinct answer would confirm the factor to whoever sent it.
//
// Red on main: core returned a bare ErrMutationAuditUnavailable for the refusal,
// sendAuditUnavailable answered 503 + Retry-After, and nothing was counted.
package handlers

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// loginRowRefusal refuses the audit append of one event type, in or out of a
// transaction, and counts the refusals so a test can prove it fired. onSecretRead,
// when set, runs before every GetMFASecret: on the second factor that is after the
// user was read and the lockout gate passed, and before the code's verdict.
type loginRowRefusal struct {
	eventType    string
	hits         atomic.Int32
	onSecretRead func()
}

func (r *loginRowRefusal) wrap(inner corestorage.Storage) corestorage.Storage {
	return storagetest.Hooked(inner, &storagetest.StoreHooks{
		WrapTx: true,
		GetMFASecret: func(next corestorage.Storage, ctx context.Context, userID uint) (*models.MFASecret, error) {
			if r.onSecretRead != nil {
				r.onSecretRead()
			}
			return next.GetMFASecret(ctx, userID)
		},
		LogAuditEvent: func(next corestorage.Storage, ctx context.Context, e *models.AuditEvent) error {
			if e.EventType == r.eventType {
				r.hits.Add(1)
				return assert.AnError
			}
			return next.LogAuditEvent(ctx, e)
		},
		LogAuditEventWithAccessLog: func(next corestorage.Storage, ctx context.Context, e *models.AuditEvent, al *models.SecretAccessLog) error {
			if e.EventType == r.eventType {
				r.hits.Add(1)
				return assert.AnError
			}
			return next.LogAuditEventWithAccessLog(ctx, e, al)
		},
	})
}

func requireNoSession(t *testing.T, db *gorm.DB) {
	t.Helper()
	var sessions int64
	require.NoError(t, db.Model(&models.Session{}).Count(&sessions).Error)
	assert.Zero(t, sessions, "a login whose row was refused must leave no session")
}

// newMFAAuditRefusalEnv is newIdentityFailClosedTestHandler over r's refusing
// storage, with the lockout policy on so both legs' counting is comparable.
func newMFAAuditRefusalEnv(t *testing.T, r *loginRowRefusal) (*AuthHandler, string, time.Time, *gorm.DB) {
	t.Helper()
	h, secret, fixed, db, _ := newMFAAuditRefusalEnvWithRecoveryCodes(t, r)
	return h, secret, fixed, db
}

// newMFAAuditRefusalEnvWithRecoveryCodes is newMFAAuditRefusalEnv that also returns
// the recovery codes the activation issued.
func newMFAAuditRefusalEnvWithRecoveryCodes(t *testing.T, r *loginRowRefusal) (*AuthHandler, string, time.Time, *gorm.DB, []string) {
	t.Helper()
	db := sqlitetest.Open(t, "kxmfaauditrefusal")
	require.NoError(t, db.AutoMigrate(
		&models.User{}, &models.MFASecret{}, &models.MFARecoveryCode{}, &models.MFAChallenge{},
		&models.Session{}, &models.AuditEvent{}, &models.MFAStepupToken{}, &models.MFAStepUpGrant{},
		&models.LoginAttempt{}, &models.Role{}, &models.Permission{}, &models.RolePermission{},
		&models.UserRole{}, &models.Notification{},
	))
	hash, err := bcrypt.GenerateFromPassword([]byte(identityFailClosedTestPassword), bcrypt.MinCost)
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.User{
		ID: 1, Username: "alice", UsernameFolded: "alice", Email: "alice@example.com", EmailFolded: "alice@example.com",
		PasswordHash: string(hash), AccountState: "active",
	}).Error)

	c := core.NewKeyorixCore(r.wrap(store.NewLocalStorage(db)))
	c.SetLoginLockoutPolicy(core.LoginLockoutPolicy{
		Enabled: true, MaxAttempts: 3, Window: time.Hour, BaseCooldown: 15 * time.Minute, MaxCooldown: time.Hour,
	})
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("test-passphrase"))
	c.SetAuthEncryptor(enc)

	activationTime := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)
	c.SetClockForTesting(func() time.Time { return activationTime })
	ctx := context.Background()
	_, secret, err := c.BeginMFAEnrollment(ctx, 1)
	require.NoError(t, err)
	actCode, err := totp.GenerateCode(secret, activationTime)
	require.NoError(t, err)
	codes, err := c.ActivateMFA(ctx, 1, actCode, identityFailClosedTestPassword, "")
	require.NoError(t, err)
	require.NotEmpty(t, codes)
	fixed := activationTime.Add(totpStepDuration)
	c.SetClockForTesting(func() time.Time { return fixed })
	return NewAuthHandler(c, false), secret, fixed, db, codes
}

func TestVerifyMFA_LoginRowRefusedIsIdenticalToAWrongCode(t *testing.T) {
	// Control: a wrong code, nothing refused that it could reach.
	cr := &loginRowRefusal{eventType: "mfa.login_verified"}
	ch, secret, fixed, dbc := newMFAAuditRefusalEnv(t, cr)
	good, err := totp.GenerateCode(secret, fixed)
	require.NoError(t, err)
	wrong := "000000"
	if good == wrong {
		wrong = "111111"
	}
	cchal, err := ch.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	control := observeHTTP(t, dbc, postVerifyMFA(t, ch, cchal, wrong))
	require.Equal(t, http.StatusUnauthorized, control.status, "control: a wrong code must be 401")
	require.EqualValues(t, 1, control.lockout.failedAttempts, "control: a wrong code counts once")

	// Probe: the correct code, its mfa.login_verified row refused.
	pr := &loginRowRefusal{eventType: "mfa.login_verified"}
	ph, psecret, pfixed, dbp := newMFAAuditRefusalEnv(t, pr)
	pcode, err := totp.GenerateCode(psecret, pfixed)
	require.NoError(t, err)
	pchal, err := ph.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	probe := observeHTTP(t, dbp, postVerifyMFA(t, ph, pchal, pcode))
	require.Positive(t, pr.hits.Load(), "the mfa.login_verified refusal must have fired -- if not, the code never matched and this test proves nothing")

	assert.Equal(t, http.StatusUnauthorized, probe.status, "a correct code whose login row was refused must answer 401, not 503 audit_unavailable")
	requireIdenticalResponse(t, control, probe, "mfa-verify/login-row-refused")
	requireNoSession(t, dbp)
}

// The recovery-code leg (LOGIN-OUTAGE-SALVAGE-1): a correct recovery code whose
// mfa.recovery_used row is refused answers exactly like a wrong code too. The two
// rows commit with the session, so the refusal leaves no session either.
func TestVerifyMFA_RecoveryRowRefusedIsIdenticalToAWrongCode(t *testing.T) {
	// Control: a wrong code, nothing refused that it could reach.
	cr := &loginRowRefusal{eventType: "mfa.recovery_used"}
	ch, _, _, dbc, _ := newMFAAuditRefusalEnvWithRecoveryCodes(t, cr)
	cchal, err := ch.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	control := observeHTTP(t, dbc, postVerifyMFA(t, ch, cchal, "000000"))
	require.Equal(t, http.StatusUnauthorized, control.status, "control: a wrong code must be 401")
	require.EqualValues(t, 1, control.lockout.failedAttempts, "control: a wrong code counts once")

	// Probe: a valid recovery code, its mfa.recovery_used row refused.
	pr := &loginRowRefusal{eventType: "mfa.recovery_used"}
	ph, _, _, dbp, codes := newMFAAuditRefusalEnvWithRecoveryCodes(t, pr)
	pchal, err := ph.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	probe := observeHTTP(t, dbp, postVerifyMFA(t, ph, pchal, codes[0]))
	require.Positive(t, pr.hits.Load(), "the mfa.recovery_used refusal must have fired -- if not, the recovery code never matched and this test proves nothing")

	assert.Equal(t, http.StatusUnauthorized, probe.status, "a correct recovery code whose row was refused must answer 401, not 503 audit_unavailable")
	requireIdenticalResponse(t, control, probe, "mfa-verify/recovery-row-refused")
	requireNoSession(t, dbp)
}

func TestFinishWebAuthnLogin_LoginRowRefusedIsIdenticalToAFailedAssertion(t *testing.T) {
	cr := &loginRowRefusal{eventType: "webauthn.login_verified"}
	ch, _, dbc := newWebAuthnCompletionEnvOver(t, cr.wrap)
	badCred, challenge := wcAssertionJSON(t, true)
	cchal, err := ch.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	ctok := wcSeedCeremony(t, dbc, challenge, 1, "login")
	control := observeHTTP(t, dbc, postFinishWebAuthnLogin(t, ch, cchal, ctok, badCred))
	require.Equal(t, http.StatusUnauthorized, control.status, "control: a tampered assertion must be 401")

	pr := &loginRowRefusal{eventType: "webauthn.login_verified"}
	ph, _, dbp := newWebAuthnCompletionEnvOver(t, pr.wrap)
	goodCred, challenge2 := wcAssertionJSON(t, false)
	pchal, err := ph.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	ptok := wcSeedCeremony(t, dbp, challenge2, 1, "login")
	probe := observeHTTP(t, dbp, postFinishWebAuthnLogin(t, ph, pchal, ptok, goodCred))
	require.Positive(t, pr.hits.Load(), "the webauthn.login_verified refusal must have fired -- if not, the assertion never verified")

	assert.Equal(t, http.StatusUnauthorized, probe.status, "a verified assertion whose login row was refused must answer 401, not 503 audit_unavailable")
	requireIdenticalResponse(t, control, probe, "webauthn-login/login-row-refused")
	requireNoSession(t, dbp)
}

func TestFinishWebAuthnPasswordlessLogin_LoginRowRefusedIsIdenticalToAFailedAssertion(t *testing.T) {
	cr := &loginRowRefusal{eventType: "webauthn.passwordless_login"}
	ch, _, dbc := newWebAuthnCompletionEnvOver(t, cr.wrap)
	badCred, challenge := wcAssertionJSONWithUserHandle(t, true)
	ctok := wcSeedCeremony(t, dbc, challenge, 0, "passwordless")
	control := observeHTTP(t, dbc, postFinishPasswordless(t, ch, ctok, badCred))
	require.Equal(t, http.StatusUnauthorized, control.status, "control: a tampered assertion must be 401")

	pr := &loginRowRefusal{eventType: "webauthn.passwordless_login"}
	ph, _, dbp := newWebAuthnCompletionEnvOver(t, pr.wrap)
	goodCred, challenge2 := wcAssertionJSONWithUserHandle(t, false)
	ptok := wcSeedCeremony(t, dbp, challenge2, 0, "passwordless")
	probe := observeHTTP(t, dbp, postFinishPasswordless(t, ph, ptok, goodCred))
	require.Positive(t, pr.hits.Load(), "the webauthn.passwordless_login refusal must have fired -- if not, the assertion never verified")

	assert.Equal(t, http.StatusUnauthorized, probe.status, "a verified passkey whose login row was refused must answer 401, not 503 audit_unavailable")
	requireIdenticalResponse(t, control, probe, "webauthn-passwordless/login-row-refused")
	requireNoSession(t, dbp)
}
