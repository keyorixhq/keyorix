package handlers

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/httpx"
)

// The transaction that inserts a login's session together with its auth.login
// row (mintAuditedLoginSessionFor, #4718) and the audit write inside it are
// post-verdict too: the password or code has matched. A fault in either must
// cost exactly what a wrong credential costs, and the trail must say what
// happened: one auth.login_error, no auth.login, no session. The server/faultops
// oracleAByDesignErrors rows for these tuples cite these subtests.
//
// With lockout on (the production default) the session transaction is not the
// first WithTransaction of the request: the post-match lock recheck opens one
// first. The call numbers are therefore read off a fault-free run's call log
// (sessionTxCalls), never pinned, so the fault lands on the session
// transaction whatever runs before it.
//
// What these do not cover: a fault in the lock recheck itself (a different
// transaction, opened before the session one).

// sessionTxCalls drives one fault-free request through run (in the state the
// probe will be in: at threshold-1 the login writes a best-effort audit row
// before the recheck, which shifts LogAuditEvent's numbering) and returns, as
// 1-based per-method call numbers counted from the start of that request, the
// WithTransaction that inserts the session and the first LogAuditEvent inside
// it. The session transaction is the WithTransaction whose next storage call is
// CreateSession.
func sessionTxCalls(t *testing.T, fs *faultstorage.FaultyStorage, run func()) (withTx, logAudit int) {
	t.Helper()
	fs.Arm(nil)
	start := len(fs.Calls())
	run()
	httpx.DrainBackgroundGoroutines()
	calls := fs.Calls()[start:]
	counts := map[string]int{}
	inSessionTx := false
	for i, c := range calls {
		counts[c.Method]++
		switch {
		case c.Method == "WithTransaction" && withTx == 0 && i+1 < len(calls) && calls[i+1].Method == "CreateSession":
			withTx, inSessionTx = counts[c.Method], true
		case c.Method == "LogAuditEvent" && inSessionTx && logAudit == 0:
			logAudit = counts[c.Method]
		}
	}
	require.NotZero(t, withTx, "calibration: no WithTransaction followed by CreateSession in a fault-free login; the session is no longer minted in its own transaction")
	require.NotZero(t, logAudit, "calibration: no LogAuditEvent after the session insert; auth.login is no longer written in the session transaction")
	return withTx, logAudit
}

// addedAuditTypes returns the event types of the audit rows after id.
func addedAuditTypes(t *testing.T, db *gorm.DB, after int64) []string {
	t.Helper()
	var added []models.AuditEvent
	require.NoError(t, db.Where("id > ?", after).Order("id").Find(&added).Error)
	types := []string{}
	for _, a := range added {
		types = append(types, a.EventType)
	}
	return types
}

// requireLoginErrorTrail asserts the probe wrote the control's audit trail with
// its wrong-credential event (auth.login_failed, mfa.failed) replaced by
// auth.login_error (#2894: the denial says a storage fault refused a matching
// credential) and no auth.login, and left no session.
func requireLoginErrorTrail(t *testing.T, db *gorm.DB, auditBefore int64, control []string, wrongEvent string) {
	t.Helper()
	want := []string{}
	for _, typ := range control {
		if typ == wrongEvent {
			typ = "auth.login_error"
		}
		want = append(want, typ)
	}
	require.Contains(t, want, "auth.login_error", "control: the wrong credential must have audited %s", wrongEvent)
	assert.ElementsMatch(t, want, addedAuditTypes(t, db, auditBefore), "audit trail of the post-verdict denial")
	var sessions int64
	require.NoError(t, db.Model(&models.Session{}).Count(&sessions).Error)
	assert.Zero(t, sessions, "a post-verdict fault must leave no live session")
}

func maxAuditID(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var id int64
	require.NoError(t, db.Model(&models.AuditEvent{}).Select("COALESCE(MAX(id), 0)").Scan(&id).Error)
	return id
}

func TestLogin_SessionTxFaultCostsTheSameAsAWrongPassword(t *testing.T) {
	calEnv := newLockoutOracleEnv(t)
	calEnv.driveToThresholdMinusOne(t)
	httpx.DrainBackgroundGoroutines()
	withTx, logAudit := sessionTxCalls(t, calEnv.fs, func() {
		w := calEnv.postLogin(t, lockoutOracleTestPassword)
		require.Equal(t, 200, w.Code, "calibration: the fault-free login must succeed: %s", w.Body.String())
	})
	for _, c := range []struct {
		method string
		nth    int
		kind   faultstorage.FaultKind
	}{
		{"WithTransaction", withTx, faultstorage.KindError},
		{"WithTransaction", withTx, faultstorage.KindPanic},
		{"LogAuditEvent", logAudit, faultstorage.KindError},
		{"LogAuditEvent", logAudit, faultstorage.KindPanic},
		{"LogAuditEvent", logAudit, faultstorage.KindEffectThenError},
	} {
		t.Run(c.method+"/"+c.kind.String(), func(t *testing.T) {
			ctrlEnv := newLockoutOracleEnv(t)
			ctrlEnv.driveToThresholdMinusOne(t)
			httpx.DrainBackgroundGoroutines()
			ctrlAudit := maxAuditID(t, ctrlEnv.db)
			cw := ctrlEnv.postLogin(t, "still-not-her-password")
			httpx.DrainBackgroundGoroutines()
			control := ctrlEnv.observe(t, cw)
			controlTrail := addedAuditTypes(t, ctrlEnv.db, ctrlAudit)
			require.True(t, control.locked, "control: a wrong password at threshold-1 must lock the account, or this test proves nothing")

			probeEnv := newLockoutOracleEnv(t)
			probeEnv.driveToThresholdMinusOne(t)
			httpx.DrainBackgroundGoroutines()
			auditBefore := maxAuditID(t, probeEnv.db)
			probeEnv.fs.Arm(&faultstorage.FaultSpec{Method: c.method, NthCall: c.nth, Kind: c.kind, Err: assert.AnError})
			w := probeEnv.postLogin(t, lockoutOracleTestPassword)
			httpx.DrainBackgroundGoroutines()
			require.True(t, probeEnv.fs.Fired(), "the armed %s#%d fault must actually have fired", c.method, c.nth)
			probeEnv.fs.Arm(nil)

			requireIndistinguishable(t, control, probeEnv.observe(t, w), "login/"+c.method)
			requireLoginErrorTrail(t, probeEnv.db, auditBefore, controlTrail, "auth.login_failed")
		})
	}
}

func TestVerifyMFA_SessionTxFaultCostsTheSameAsAWrongCode(t *testing.T) {
	calEnv := newLockoutOracleEnvWithMFA(t)
	calEnv.driveMFAToThresholdMinusOne(t)
	httpx.DrainBackgroundGoroutines()
	withTx, logAudit := sessionTxCalls(t, calEnv.fs, func() {
		w := calEnv.postVerifyFresh(t)
		require.Equal(t, 200, w.Code, "calibration: the fault-free verify must succeed: %s", w.Body.String())
	})
	for _, c := range []struct {
		method string
		nth    int
		kind   faultstorage.FaultKind
	}{
		{"WithTransaction", withTx, faultstorage.KindError},
		{"WithTransaction", withTx, faultstorage.KindPanic},
		{"LogAuditEvent", logAudit, faultstorage.KindError},
		{"LogAuditEvent", logAudit, faultstorage.KindPanic},
		{"LogAuditEvent", logAudit, faultstorage.KindEffectThenError},
	} {
		t.Run(c.method+"/"+c.kind.String(), func(t *testing.T) {
			ctrlEnv := newLockoutOracleEnvWithMFA(t)
			ctrlEnv.driveMFAToThresholdMinusOne(t)
			httpx.DrainBackgroundGoroutines()
			ctrlCh, err := ctrlEnv.h.coreService.CreateMFAChallenge(context.Background(), 1)
			require.NoError(t, err)
			ctrlAudit := maxAuditID(t, ctrlEnv.db)
			cw := ctrlEnv.postVerify(t, ctrlCh, "000000")
			httpx.DrainBackgroundGoroutines()
			control := ctrlEnv.observe(t, cw)
			controlTrail := addedAuditTypes(t, ctrlEnv.db, ctrlAudit)
			require.True(t, control.locked, "control: a wrong code at threshold-1 must lock the account")

			probeEnv := newLockoutOracleEnvWithMFA(t)
			probeEnv.driveMFAToThresholdMinusOne(t)
			httpx.DrainBackgroundGoroutines()
			probeCh, err := probeEnv.h.coreService.CreateMFAChallenge(context.Background(), 1)
			require.NoError(t, err)
			code, err := totp.GenerateCode(probeEnv.totpSecret, probeEnv.clock)
			require.NoError(t, err)
			auditBefore := maxAuditID(t, probeEnv.db)
			probeEnv.fs.Arm(&faultstorage.FaultSpec{Method: c.method, NthCall: c.nth, Kind: c.kind, Err: assert.AnError})
			w := probeEnv.postVerify(t, probeCh, code)
			httpx.DrainBackgroundGoroutines()
			require.True(t, probeEnv.fs.Fired(), "the armed %s#%d fault must actually have fired", c.method, c.nth)
			probeEnv.fs.Arm(nil)

			requireIndistinguishable(t, control, probeEnv.observe(t, w), "mfa-verify/"+c.method)
			requireLoginErrorTrail(t, probeEnv.db, auditBefore, controlTrail, "mfa.failed")
		})
	}
}

// postVerifyFresh posts a correct code for a new challenge.
func (e *lockoutOracleEnv) postVerifyFresh(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	ch, err := e.h.coreService.CreateMFAChallenge(context.Background(), 1)
	require.NoError(t, err)
	code, err := totp.GenerateCode(e.totpSecret, e.clock)
	require.NoError(t, err)
	return e.postVerify(t, ch, code)
}

func TestFinishWebAuthnLogin_SessionTxFaultCostsTheSameAsAFailedAssertion(t *testing.T) {
	ceremony := func(t *testing.T, h *AuthHandler, db *gorm.DB, tamper bool) func() *httptest.ResponseRecorder {
		cred, challenge := wcAssertionJSON(t, tamper)
		ch, err := h.coreService.CreateMFAChallenge(context.Background(), 1)
		require.NoError(t, err)
		tok := wcSeedCeremony(t, db, challenge, 1, "login")
		return func() *httptest.ResponseRecorder { return postFinishWebAuthnLogin(t, h, ch, tok, cred) }
	}
	calH, calFS, calDB := newWebAuthnCompletionEnv(t)
	post := ceremony(t, calH, calDB, false)
	withTx, logAudit := sessionTxCalls(t, calFS, func() {
		w := post()
		require.Equal(t, 200, w.Code, "calibration: the fault-free assertion must log in: %s", w.Body.String())
	})
	for _, c := range []struct {
		method string
		nth    int
		kind   faultstorage.FaultKind
	}{
		{"WithTransaction", withTx, faultstorage.KindError},
		{"WithTransaction", withTx, faultstorage.KindPanic},
		{"LogAuditEvent", logAudit, faultstorage.KindError},
		{"LogAuditEvent", logAudit, faultstorage.KindPanic},
		{"LogAuditEvent", logAudit, faultstorage.KindEffectThenError},
	} {
		t.Run(c.method+"/"+c.kind.String(), func(t *testing.T) {
			ch, _, cdb := newWebAuthnCompletionEnv(t)
			ctrlAudit := maxAuditID(t, cdb)
			cw := ceremony(t, ch, cdb, true)()
			httpx.DrainBackgroundGoroutines()
			control := observeHTTP(t, cdb, cw)
			controlTrail := addedAuditTypes(t, cdb, ctrlAudit)
			require.Equal(t, 401, control.status, "control: a tampered assertion must be refused")

			ph, pfs, pdb := newWebAuthnCompletionEnv(t)
			post := ceremony(t, ph, pdb, false)
			auditBefore := maxAuditID(t, pdb)
			pfs.Arm(&faultstorage.FaultSpec{Method: c.method, NthCall: c.nth, Kind: c.kind, Err: assert.AnError})
			w := post()
			httpx.DrainBackgroundGoroutines()
			require.True(t, pfs.Fired(), "the armed %s#%d fault must actually have fired", c.method, c.nth)
			pfs.Arm(nil)

			requireIdenticalResponse(t, control, observeHTTP(t, pdb, w), "webauthn-login/"+c.method)
			assert.Equal(t, loginAttemptRows(t, cdb), loginAttemptRows(t, pdb), "the slot is kept as a failed assertion keeps it")
			requireLoginErrorTrail(t, pdb, auditBefore, controlTrail, "webauthn.failed")
		})
	}
}
