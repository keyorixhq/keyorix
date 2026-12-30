package handlers

// CORE-REFUSAL-TAILS-2 item 1: the auth.login_error row of a login denied by a
// storage fault AFTER a passkey assertion or an MFA code verified must name the
// credential that matched, not "the password". Driven over HTTP through the
// handlers that write the row, so a handler still calling LogAuthError (which
// words every row as the password) fails here.

import (
	"context"
	"net/http"
	"testing"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// loginErrorDescription waits for the one auth.login_error row and returns its
// description.
func loginErrorDescription(t *testing.T, db *gorm.DB) string {
	t.Helper()
	require.Equal(t, int64(1), waitForAuditEvent(t, db, "auth.login_error"), "exactly one auth.login_error row")
	var ev models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", "auth.login_error").First(&ev).Error)
	require.NotNil(t, ev.Success)
	assert.False(t, *ev.Success, "auth.login_error stays Success=false")
	return ev.Description
}

func TestFinishWebAuthnLogin_PostVerdictFaultAuditNamesThePasskey(t *testing.T) {
	h, fs, db := newWebAuthnCompletionEnv(t)
	cred, challenge := wcAssertionJSON(t, false)
	mfaChallenge, err := h.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	tok := wcSeedCeremony(t, db, challenge, 1, "login")
	fs.Arm(&faultstorage.FaultSpec{Method: "GetUserPermissions", NthCall: 1, Kind: faultstorage.KindError, Err: assert.AnError})
	postFinishWebAuthnLogin(t, h, mfaChallenge, tok, cred)
	require.True(t, fs.Fired(), "the fault must fire after the assertion verified")

	assert.Equal(t, "Login for username alice denied by a storage error AFTER the passkey matched", loginErrorDescription(t, db))
}

func TestFinishWebAuthnPasswordlessLogin_PostVerdictFaultAuditNamesThePasskey(t *testing.T) {
	h, fs, db := newWebAuthnCompletionEnv(t)
	cred, challenge := wcAssertionJSONWithUserHandle(t, false)
	tok := wcSeedCeremony(t, db, challenge, 0, "passwordless")
	fs.Arm(&faultstorage.FaultSpec{Method: "GetUserPermissions", NthCall: 1, Kind: faultstorage.KindError, Err: assert.AnError})
	postFinishPasswordless(t, h, tok, cred)
	require.True(t, fs.Fired(), "the fault must fire after the assertion verified")

	assert.Equal(t, "Login for username alice denied by a storage error AFTER the passkey matched", loginErrorDescription(t, db))
}

func TestVerifyMFA_PostVerdictFaultAuditNamesTheMFACode(t *testing.T) {
	env := newLockoutOracleEnvWithMFA(t)
	ch, err := env.h.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	code, err := totp.GenerateCode(env.totpSecret, env.clock)
	require.NoError(t, err)
	env.fs.Arm(&faultstorage.FaultSpec{Method: "CreateSession", NthCall: 1, Kind: faultstorage.KindError, Err: assert.AnError})
	w := env.postVerify(t, ch, code)
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.True(t, env.fs.Fired())
	env.fs.Arm(nil)

	assert.Equal(t, "Login for username alice denied by a storage error AFTER the MFA code matched", loginErrorDescription(t, env.db))
}
