package handlers

import (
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
// the same either way.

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
