package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/httpx"
)

// POST /auth/login reserves the per-IP login-attempt slot before core runs
// (F2). A storage ERROR before the password is compared comes back as
// core.ErrLoginNotEvaluated and the handler returns the slot (#2745, #2936): no
// credential was checked, so the IP's budget is not charged. The same call
// PANICKING used to skip that branch: the panic unwound to the Recovery
// middleware and the slot stayed counted, so a server fault cost the client
// one login attempt before any password was looked at. VerifyMFA and
// FinishWebAuthnLogin release on a pre-verdict panic (#3048,
// verifyMFALoginReleasingOnPanic and its WebAuthn twin); password login now
// does the same through loginReleasingOnPanic, with core marking the verdict
// right after the password compare.
//
// The oracle is the error kind of the same call: for every storage call a
// fault-free correct-password login makes, the panic must leave the slot
// exactly where its error leaves it. Before the verdict that is released,
// after it counted (a faulted correct password must not be cheaper than a
// wrong one, #2880). The pre-verdict set is derived from the error kind, not
// listed, and calibrated below so it cannot come out empty or swallow the
// post-verdict calls.

// passwordLoginTrace is the storage calls, with their per-method ordinal, of a
// fault-free correct-password login on a fresh env.
func passwordLoginTrace(t *testing.T, account func(*testing.T, *lockoutOracleEnv)) []faultstorage.FaultSpec {
	t.Helper()
	env := newLockoutOracleEnv(t)
	account(t, env)
	env.fs.Arm(nil)
	start := len(env.fs.Calls())
	w := env.postLogin(t, lockoutOracleTestPassword)
	require.Equal(t, http.StatusOK, w.Code, "premise: the fault-free login must be delivered: %s", w.Body.String())
	httpx.DrainBackgroundGoroutines()
	counts := map[string]int{}
	var trace []faultstorage.FaultSpec
	for _, c := range env.fs.Calls()[start:] {
		counts[c.Method]++
		trace = append(trace, faultstorage.FaultSpec{Method: c.Method, NthCall: counts[c.Method]})
	}
	require.NotEmpty(t, trace)
	return trace
}

// loginSlotsAfterFault runs one correct-password login on a fresh env with
// spec armed and returns the response code and the LoginAttempt rows left.
func loginSlotsAfterFault(t *testing.T, account func(*testing.T, *lockoutOracleEnv), spec faultstorage.FaultSpec, kind faultstorage.FaultKind) (code int, slots int64) {
	t.Helper()
	env := newLockoutOracleEnv(t)
	account(t, env)
	env.fs.Arm(&faultstorage.FaultSpec{Method: spec.Method, NthCall: spec.NthCall, Kind: kind, Err: errArmedPanicValue})
	w := env.postLogin(t, lockoutOracleTestPassword)
	httpx.DrainBackgroundGoroutines()
	require.True(t, env.fs.Fired(), "%s#%d/%s did not fire", spec.Method, spec.NthCall, kind)
	return w.Code, loginAttemptRows(t, env.db)
}

// nativeAccount leaves alice as newLockoutOracleEnv builds her: a local
// account, so ssoLocalLoginRefused reads nothing.
func nativeAccount(*testing.T, *lockoutOracleEnv) {}

// ssoAdminAccount makes alice an SSO-linked global admin, the one account
// shape that keeps a local login (NA-3): ssoLocalLoginRefused then resolves
// her roles before the password is compared, so those reads are pre-verdict
// too.
func ssoAdminAccount(t *testing.T, env *lockoutOracleEnv) {
	t.Helper()
	// The group-role read joins these; the env does not migrate them.
	require.NoError(t, env.db.AutoMigrate(&models.Project{}, &models.Environment{}, &models.Group{}, &models.UserGroup{}, &models.GroupRole{}))
	require.NoError(t, env.db.Model(&models.User{}).Where("id = ?", 1).Update("external_id", "sso:idp|alice").Error)
	role := models.Role{Name: "panic-slot-admin", BypassesPermissionChecks: true}
	require.NoError(t, env.db.Create(&role).Error)
	require.NoError(t, env.db.Create(&models.UserRole{UserID: 1, RoleID: role.ID}).Error)
}

func TestLogin_PanicCostsTheSlotWhatItsErrorCosts(t *testing.T) {
	for _, acct := range []struct {
		name    string
		account func(*testing.T, *lockoutOracleEnv)
		// preVerdict is the calibration: calls the error kind must show as
		// released (ErrLoginNotEvaluated). CreateSession#1, after the
		// password matched, must not be among them.
		preVerdict []string
	}{
		{"native", nativeAccount, []string{"GetUserByUsername#1"}},
		{"sso-linked admin", ssoAdminAccount, []string{"GetUserByUsername#1", "GetUserRoleIDsAt#1", "GetUserGroupRoleIDsAt#1", "RoleSetBypassesPermissionChecks#1"}},
	} {
		t.Run(acct.name, func(t *testing.T) {
			released := map[string]bool{}
			for _, spec := range passwordLoginTrace(t, acct.account) {
				label := fmt.Sprintf("%s#%d", spec.Method, spec.NthCall)
				t.Run(label, func(t *testing.T) {
					errCode, errSlots := loginSlotsAfterFault(t, acct.account, spec, faultstorage.KindError)
					_, panicSlots := loginSlotsAfterFault(t, acct.account, spec, faultstorage.KindPanic)
					if errCode == http.StatusUnauthorized && errSlots == 0 {
						released[label] = true
					}
					assert.Equal(t, errSlots, panicSlots,
						"%s: the error kind leaves %d LoginAttempt row(s), the panic kind %d. A panic before the "+
							"password is compared must hand the slot back like ErrLoginNotEvaluated does; after it "+
							"the slot stays counted like any post-verdict fault", label, errSlots, panicSlots)
				})
			}
			for _, call := range acct.preVerdict {
				assert.True(t, released[call], "calibration: %s's error must release the slot (ErrLoginNotEvaluated); released set: %v", call, released)
			}
			assert.False(t, released["CreateSession#1"], "calibration: CreateSession#1 is post-verdict and must keep the slot; released set: %v", released)
		})
	}
}

// TestLogin_PanicAfterAWrongPasswordKeepsTheSlot: the password was compared and
// found wrong, then recording the failure panicked (recordFailedLogin's
// LockUserForUpdate). That request was a real failed attempt, so the verdict
// mark must sit before recordFailedLogin and the slot stays counted. Since
// LOGIN-LOCK-PANIC-1 core denies that panic as its error, with the same 401 a
// correct password gets when its lock re-check panics on the same call.
func TestLogin_PanicAfterAWrongPasswordKeepsTheSlot(t *testing.T) {
	env := newLockoutOracleEnv(t)
	env.fs.Arm(&faultstorage.FaultSpec{Method: "LockUserForUpdate", NthCall: 1, Kind: faultstorage.KindPanic, Err: errArmedPanicValue})
	w := env.postLogin(t, "wrong-"+lockoutOracleTestPassword)
	httpx.DrainBackgroundGoroutines()
	require.True(t, env.fs.Fired(), "the wrong password must reach recordFailedLogin")
	assert.Equal(t, http.StatusUnauthorized, w.Code, "the panic is denied like its error, not answered with the Recovery 500")
	assert.EqualValues(t, 1, loginAttemptRows(t, env.db),
		"a wrong password was evaluated before the panic: the failed attempt keeps its slot (#3048)")
}

// TestLogin_PanicReachesTheCallerUnchanged: the wrapper releases and
// re-panics with the original value; it never turns a crash into an answer.
func TestLogin_PanicReachesTheCallerUnchanged(t *testing.T) {
	env := newLockoutOracleEnv(t)
	env.fs.Arm(&faultstorage.FaultSpec{Method: "GetUserByUsername", NthCall: 1, Kind: faultstorage.KindPanic, Err: errArmedPanicValue})
	rec := recoverPanic(func() { env.postLoginUnrecovered(t, lockoutOracleTestPassword) })
	require.True(t, env.fs.Fired())
	assert.Equal(t, errArmedPanicValue, rec, "the panic must reach the caller with its ORIGINAL value")
	assert.Zero(t, loginAttemptRows(t, env.db), "GetUserByUsername panicked before the password was compared: the slot is released")
}

// postLoginUnrecovered is postLogin without the Recovery middleware, so a test
// sees the value a panic carries out of the handler.
func (e *lockoutOracleEnv) postLoginUnrecovered(t *testing.T, password string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"username": "alice", "password": password})
	require.NoError(t, err)
	e.h.Login(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(body)))
}
