package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// loginErrorDescription runs log against a mocked audit sink and returns the one
// auth.login_error row's description.
func loginErrorDescription(t *testing.T, log func(c *KeyorixCore)) string {
	t.Helper()
	ms, c := auditCore(t)
	log(c)
	var got []*models.AuditEvent
	for _, call := range ms.Calls {
		if call.Method == "LogAuditEvent" {
			got = append(got, call.Arguments.Get(1).(*models.AuditEvent))
		}
	}
	require.Len(t, got, 1)
	require.Equal(t, "auth.login_error", got[0].EventType)
	require.NotNil(t, got[0].Success)
	require.False(t, *got[0].Success)
	return got[0].Description
}

// TestLogAuthErrorAfter_NamesTheMatchedCredential: a storage fault after a
// passkey assertion verified is audited as auth.login_error whose detail says the
// passkey matched, not the password. The password wording and the event type are
// unchanged.
func TestLogAuthErrorAfter_NamesTheMatchedCredential(t *testing.T) {
	t.Parallel()
	fault := errors.New("storage down")

	passkey := loginErrorDescription(t, func(c *KeyorixCore) {
		c.LogAuthErrorAfter(context.Background(), AuthCredentialPasskey, "alice", "10.0.0.1", fault)
	})
	require.Contains(t, passkey, "AFTER the passkey matched")
	require.NotContains(t, passkey, "password")

	password := loginErrorDescription(t, func(c *KeyorixCore) {
		c.LogAuthError(context.Background(), "alice", "10.0.0.1", fault)
	})
	require.Equal(t, "Login for username alice denied by a storage error AFTER the password matched", password)
}
