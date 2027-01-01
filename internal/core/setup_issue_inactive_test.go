package core

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/delivery"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A deactivated account (IsActive=false, state not login-blocked) is not issued a
// setup or reset link: completePasswordSetup refuses it at the consume, so a link
// handed out for it would only be a dead one (ACCOUNT-ACTIVE-PARITY-1).
func TestSetupLinkIssue_InactiveAccountGetsNoLink(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixed := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)

	t.Run("ResendAccountSetupLink refuses and issues nothing", func(t *testing.T) {
		const uid = uint(4)
		ms := new(MockStorage)
		c := NewKeyorixCore(ms)
		c.now = func() time.Time { return fixed }
		fake := &fakeDeliverer{result: delivery.DeliveryResult{Channel: delivery.ChannelSMTP, Delivered: true}}
		c.SetCredentialDelivery(fake, testBaseURL)
		anyAudit(ms)
		ms.On("GetUserRoleScopes", ctx, uid).Return([]Scope{}, nil)
		ms.On("ListUserRoleGrants", ctx, uid).Return(nil, nil)
		ms.On("GetUser", ctx, uid).Return(&models.User{ID: uid, Email: "new@acme.io", IsActive: false, AccountState: AccountPendingFirstLogin}, nil)
		ms.On("CountSetupTokensSince", ctx, SetupPurposeAccountSetup, "new@acme.io", mock.AnythingOfType("time.Time")).Return(int64(0), nil)
		ms.On("SupersedeActiveSetupTokens", ctx, SetupPurposeAccountSetup, "new@acme.io", (*uint)(nil)).Return(nil)
		ms.On("CreateSetupToken", ctx, mock.AnythingOfType("*models.SetupToken")).Return(&models.SetupToken{ID: 1}, nil)

		_, err := c.ResendAccountSetupLink(ctx, uid, 7)
		require.Error(t, err)
		require.False(t, fake.called, "no link is delivered to a deactivated account")
		ms.AssertNotCalled(t, "CreateSetupToken", mock.Anything, mock.Anything)
	})

	t.Run("RequestPasswordReset delivers nothing, response unchanged", func(t *testing.T) {
		const email = "reset@acme.io"
		ms := new(MockStorage)
		c := NewKeyorixCore(ms)
		c.now = func() time.Time { return fixed }
		done := make(chan struct{})
		fake := &fakeDeliverer{echoLink: true, result: delivery.DeliveryResult{Channel: delivery.ChannelSMTP, Delivered: true}, done: done}
		c.SetCredentialDelivery(fake, testBaseURL)
		anyAudit(ms)
		ms.On("GetUserByEmail", ctx, email).Return(&models.User{ID: 9, Email: email, IsActive: false, AccountState: AccountActive}, nil)
		ms.On("CountSetupTokensSince", ctx, SetupPurposePasswordResetLink, email, mock.AnythingOfType("time.Time")).Return(int64(0), nil)
		ms.On("SupersedeActiveSetupTokens", ctx, SetupPurposePasswordResetLink, email, (*uint)(nil)).Return(nil)
		ms.On("CreateSetupToken", ctx, mock.AnythingOfType("*models.SetupToken")).Return(&models.SetupToken{ID: 1}, nil)

		require.NoError(t, c.RequestPasswordReset(ctx, email), "the response never changes")
		select {
		case <-done:
			t.Fatal("a reset link was delivered to a deactivated account")
		case <-time.After(300 * time.Millisecond):
		}
	})
}
