package core

// credential_display_sentinel_test.go — #4963: a withheld credential is reported
// with its own sentinel (ErrCredentialDisplayUnrecorded) on top of
// ErrMutationAuditUnavailable, so a transport can say "issue a new one" instead of
// "nothing was changed". The behaviour itself is pinned by
// credential_display_fail_closed_test.go.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCredentialDisplay_WithheldCredentialCarriesItsSentinel(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	admin, err := st.GetUserByUsername(ctx, "admin")
	require.NoError(t, err)
	o := withDisplayOutage(c)

	o.arm(EventCredentialDisplayedOutOfBand)
	_, res, err := c.CreateUserWithOneTimePassword(ctx, &CreateUserRequest{
		Username: "otp-sentinel", Email: "otp-sentinel@example.com", DisplayName: "OTP Sentinel",
	}, admin.ID, false)
	o.arm("")

	require.Nil(t, res)
	require.ErrorIs(t, err, ErrCredentialDisplayUnrecorded)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "transports answer it as an audit outage")
	require.NotContains(t, CredentialDisplayUnrecordedMessage, "nothing was changed")
}
