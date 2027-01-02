package core

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/delivery"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestPreProofPasswordReset_BlockedAnswersLikeUnknown: a self-service reset
// request proves nothing, so a blocked account (every blockedAccountVariants
// entry, and a SCIM-managed one) must get what an unknown address gets: a nil
// answer and no link. Before ACCOUNT-ORACLE-SWEEP-1 the gate was
// AccountLoginBlocked alone, so an is_active=false account in a non-blocked
// state (admin deactivation, SCIM deactivation of a forced-reset account) was
// minted and mailed a reset link: the caller's answer was equal, the effect
// was not. The storage double expects the whole issue-and-deliver path, so the
// only thing that keeps the link from going out is the gate; the deliverer's
// done channel is the effect observed.
func TestPreProofPasswordReset_BlockedAnswersLikeUnknown(t *testing.T) {
	t.Parallel()
	const email = "blocked@acme.io"
	fixed := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)

	// requestAndObserve asks for a reset of user (nil: no such account) with a
	// storage double ready to issue it, and reports whether a link was
	// delivered or a token created within the wait.
	requestAndObserve := func(t *testing.T, user *models.User, wait time.Duration) bool {
		t.Helper()
		ctx := context.Background()
		done := make(chan struct{})
		fake := &fakeDeliverer{result: delivery.DeliveryResult{Channel: delivery.ChannelSMTP, Delivered: true}, done: done}
		ms := new(MockStorage)
		c := NewKeyorixCore(ms)
		c.now = func() time.Time { return fixed }
		c.SetCredentialDelivery(fake, testBaseURL)
		anyAudit(ms)
		if user == nil {
			ms.On("GetUserByEmail", ctx, email).Return(nil, fmt.Errorf("not found"))
		} else {
			ms.On("GetUserByEmail", ctx, email).Return(user, nil)
		}
		ms.On("CountSetupTokensSince", mock.Anything, SetupPurposePasswordResetLink, email, mock.Anything).Return(int64(0), nil).Maybe()
		ms.On("SupersedeActiveSetupTokens", mock.Anything, SetupPurposePasswordResetLink, email, (*uint)(nil)).Return(nil).Maybe()
		ms.On("CreateSetupToken", mock.Anything, mock.AnythingOfType("*models.SetupToken")).Return(&models.SetupToken{ID: 1}, nil).Maybe()

		require.NoError(t, c.RequestPasswordReset(ctx, email))
		select {
		case <-done:
			return true
		case <-time.After(wait):
		}
		for _, call := range ms.Calls {
			if call.Method == "CreateSetupToken" {
				return true
			}
		}
		return false
	}

	// Positive control: an active local account does get its link, so a
	// "nothing delivered" below is the gate, not a broken double.
	require.True(t, requestAndObserve(t,
		&models.User{ID: 9, Email: email, IsActive: true, AccountState: AccountActive}, 5*time.Second),
		"control: an active account must be sent a reset link")
	require.False(t, requestAndObserve(t, nil, 2*time.Second), "unknown address must get no link")

	cases := map[string]*models.User{
		"scim_managed_deactivated": {ID: 9, Email: email, IsActive: false, AccountState: AccountDeprovisioned, ExternalID: "scim:abc"},
	}
	for _, v := range blockedAccountVariants {
		cases[v.name] = &models.User{ID: 9, Email: email, IsActive: v.active, AccountState: v.state}
	}
	for name, u := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.False(t, requestAndObserve(t, u, 2*time.Second),
				"a blocked account must get what an unknown address gets: no reset link")
		})
	}
}
