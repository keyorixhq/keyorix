package core

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// An admin-deactivated account (IsActive=false, state not login-blocked) holding a
// live setup token is refused exactly like a login-blocked one: the same refusal
// text, the token not consumed, no credential revoked and no session minted. Every
// other login-class entry point refuses `!IsActive || AccountLoginBlocked(...)`.
func TestCompleteSetup_InactiveAccountRefusedLikeLoginBlocked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	raw := setupPrefix + "inactive1"
	hash := sha256Hex(raw)
	uid := uint(4)

	refusal := func(t *testing.T, user *models.User) (ms *MockStorage, err error) {
		t.Helper()
		ms = new(MockStorage)
		c := NewKeyorixCore(ms)
		ms.On("GetSetupTokenByHash", ctx, hash).Return(&models.SetupToken{
			ID: 2, State: SetupTokenActive, Purpose: SetupPurposeAccountSetup,
			SubjectEmail: "new@acme.io", SubjectUserID: &uid, ExpiresAt: c.now().Add(time.Hour),
		}, nil)
		ms.On("GetUser", ctx, uid).Return(user, nil)
		_, err = c.CompleteSetup(ctx, raw, strongPw, "ua", "1.2.3.4")
		return ms, err
	}

	_, blockedErr := refusal(t, &models.User{ID: uid, IsActive: true, AccountState: AccountSuspended})
	require.Error(t, blockedErr)

	for _, state := range []string{AccountActive, AccountPendingFirstLogin, AccountPasswordResetRequired} {
		t.Run(state, func(t *testing.T) {
			ms, err := refusal(t, &models.User{ID: uid, IsActive: false, AccountState: state})
			require.Error(t, err)
			require.EqualError(t, err, blockedErr.Error(), "an inactive account gets the login-blocked refusal text")
			require.ErrorIs(t, err, errSetupRefusedAccount)
			ms.AssertNotCalled(t, "MarkSetupTokenConsumed", mock.Anything, mock.Anything, mock.Anything)
			ms.AssertNotCalled(t, "RevokeAllPersonalAccessTokensForUser", mock.Anything, mock.Anything)
			ms.AssertNotCalled(t, "SetPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			ms.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
		})
	}
}
