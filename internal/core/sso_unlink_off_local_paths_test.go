package core

// INFOSEC-SSO-BINDING-1, REVIEW-6142-DEEP-1 M1: an administrator's unlink removes
// the SSO owner, it does not turn the account local. Before the fix the unlink
// cleared external_id, and the account then took its pre-bind password again and
// an administrator's reissue-one-time-password (a two-call account takeover).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

func TestUnlinkUserSSO_AccountStaysOffLocalPaths(t *testing.T) {
	// Both shapes bindSSOOwner and JIT provisioning write: owner columns plus
	// external_id sso:<provider>:<subject>.
	for _, name := range []string{"email-bound local account", "jit account"} {
		t.Run(name, func(t *testing.T) {
			f := newReissueFixture(t)
			ctx := context.Background()
			owner := storage.SSOOwnerBinding{Provider: "corp", Subject: "corp|123", ExternalID: ssoExternalID("corp", "corp|123")}
			ok, err := f.st.SetUserSSOOwnerIfMatches(ctx, f.target.ID, storage.SSOOwnerBinding{}, owner, f.c.now())
			require.NoError(t, err)
			require.True(t, ok)

			_, err = f.c.ReissueOneTimePassword(ctx, f.admin.ID, f.target.ID)
			require.ErrorIs(t, err, ErrReissueExternalIdentity, "precondition: a bound account is not reissued")
			_, err = f.c.VerifyPasswordCredentials(ctx, f.target.Username, reissueTargetOldPassword)
			require.ErrorIs(t, err, ErrLocalLoginSSOManaged, "precondition: a bound account has no local login")

			require.NoError(t, f.c.UnlinkUserSSO(ctx, f.admin.ID, f.target.ID))
			after := f.reload(t, f.target.ID)
			require.Empty(t, after.SSOProvider)
			require.Empty(t, after.SSOSubject)
			require.NotEmpty(t, after.ExternalID, "an unlinked account is not an external-id-less (local) account")

			_, err = f.c.ReissueOneTimePassword(ctx, f.admin.ID, f.target.ID)
			require.ErrorIs(t, err, ErrReissueExternalIdentity, "unlink must not open the account to an administrator's reissue")
			_, err = f.c.VerifyPasswordCredentials(ctx, f.target.Username, reissueTargetOldPassword)
			require.ErrorIs(t, err, ErrLocalLoginSSOManaged, "unlink must not give the old local password back")
		})
	}
}
