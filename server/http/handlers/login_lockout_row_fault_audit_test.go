package handlers

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/httpx"
)

// LOGIN-LOCK-PANIC-1. A fault on the account's lockout row during a password
// login (the lock re-check after a correct password, the failure count after a
// wrong one: the same WithTransaction and LockUserForUpdate) must be audited
// the same either way, and a panic before the password is compared, still
// answered with the Recovery 500, must leave an audit record of the attempt.

// loginAuditRows returns the event type and message of every auth.login* audit
// row in env, oldest first.
func loginAuditRows(t *testing.T, env *lockoutOracleEnv) (types, messages []string) {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, env.db.Where("event_type LIKE ?", "auth.login%").Order("id").Find(&rows).Error)
	for _, r := range rows {
		types = append(types, r.EventType)
		messages = append(messages, r.Description)
	}
	return types, messages
}

func TestLogin_LockoutRowFaultIsAuditedTheSameForBothPasswords(t *testing.T) {
	for _, method := range []string{"WithTransaction", "LockUserForUpdate"} {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindPanic, faultstorage.KindError} {
			t.Run(method+"/"+kind.String(), func(t *testing.T) {
				run := func(password string) (code int, types, messages []string) {
					env := newLockoutOracleEnv(t)
					env.fs.Arm(&faultstorage.FaultSpec{Method: method, NthCall: 1, Kind: kind, Err: errArmedPanicValue})
					w := env.postLogin(t, password)
					httpx.DrainBackgroundGoroutines()
					require.True(t, env.fs.Fired(), "%s#1 did not fire", method)
					types, messages = loginAuditRows(t, env)
					return w.Code, types, messages
				}
				cCode, cTypes, cMsgs := run(lockoutOracleTestPassword)
				wCode, wTypes, wMsgs := run("wrong-" + lockoutOracleTestPassword)
				assert.Equal(t, http.StatusUnauthorized, cCode)
				assert.Equal(t, cCode, wCode)
				assert.Equal(t, []string{"auth.login_error"}, cTypes)
				assert.Equal(t, cTypes, wTypes, "the audit event type answers whether the password was right")
				assert.Equal(t, cMsgs, wMsgs, "the audit message answers whether the password was right")
				for _, m := range cMsgs {
					assert.NotContains(t, strings.ToLower(m), "matched", "the record must name no verdict")
				}
			})
		}
	}
}

// TestLogin_PreVerdictPanicIsAuditedAsNotEvaluated: GetUserByUsername panics
// before any password is compared. The answer stays the generic Recovery 500
// (no credential was checked, so it says nothing about one) and the slot is
// returned (#6246), and the attempt now leaves the auth.login_error record its
// error kind leaves, not nothing.
func TestLogin_PreVerdictPanicIsAuditedAsNotEvaluated(t *testing.T) {
	audit := func(kind faultstorage.FaultKind) (code int, types, messages []string, slots int64) {
		env := newLockoutOracleEnv(t)
		env.fs.Arm(&faultstorage.FaultSpec{Method: "GetUserByUsername", NthCall: 1, Kind: kind, Err: errArmedPanicValue})
		w := env.postLogin(t, lockoutOracleTestPassword)
		httpx.DrainBackgroundGoroutines()
		require.True(t, env.fs.Fired())
		types, messages = loginAuditRows(t, env)
		return w.Code, types, messages, loginAttemptRows(t, env.db)
	}
	eCode, eTypes, eMsgs, eSlots := audit(faultstorage.KindError)
	pCode, pTypes, pMsgs, pSlots := audit(faultstorage.KindPanic)
	require.Equal(t, http.StatusUnauthorized, eCode, "calibration: the error kind is ErrLoginNotEvaluated")
	assert.Equal(t, http.StatusInternalServerError, pCode, "a pre-verdict panic keeps the generic Recovery 500")
	assert.Zero(t, eSlots)
	assert.Zero(t, pSlots, "the slot is returned before the verdict (#6246)")
	assert.Equal(t, eTypes, pTypes, "the panic must leave the audit record its error kind leaves")
	assert.Equal(t, eMsgs, pMsgs)
}

// TestLogin_PreVerdictPanicValueIsLoggedOnOneLine: the pre-verdict audit above
// carries the recovered panic value into LogAuthNotEvaluated's SECURITY log
// line. The value is attacker-influenced storage text, so a newline in it must
// not start a forged log line of its own (CWE-117, SEC-LOG-PANIC-1): it is
// rendered through besteffort.OneLine, never with a raw %v.
func TestLogin_PreVerdictPanicValueIsLoggedOnOneLine(t *testing.T) {
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})

	env := newLockoutOracleEnv(t)
	env.fs.Arm(&faultstorage.FaultSpec{Method: "GetUserByUsername", NthCall: 1, Kind: faultstorage.KindPanic, Err: errors.New("x\nSECURITY: forged")})
	w := env.postLogin(t, lockoutOracleTestPassword)
	httpx.DrainBackgroundGoroutines()
	require.True(t, env.fs.Fired())
	require.Equal(t, http.StatusInternalServerError, w.Code, "calibration: a pre-verdict panic keeps the Recovery 500")
	require.Contains(t, buf.String(), "storage panic before the password was compared", "calibration: the pre-verdict audit log line was written")

	for line := range strings.SplitSeq(buf.String(), "\n") {
		assert.False(t, strings.HasPrefix(line, "SECURITY: forged"), "a newline in the recovered value forged a log line: %q", line)
	}
}
