package core

// credential_display_fail_closed_test.go — #4963 (Andrei 2026-12-02): the record
// that a human was shown a credential out of band (credential.displayed_out_of_band)
// fails closed. When the audit log refuses it, no credential is handed out, and the
// credential that did commit is unusable by anyone (nobody has seen it) until a
// re-issue supersedes it.
//
// Red on main: every one of the four sites wrote the row after the commit through
// c.storage and discarded the result, so the credential came back with the call
// reporting success. The outage is failAuditTxStorage
// (secret_mutation_audit_untagged_test.go), which refuses the row on every handle,
// transaction-scoped ones included: two sites now write it inside the credential's
// own transaction, which failLogAuditEventStorage cannot reach.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// displayEvent is EventCredentialDisplayedOutOfBand, spelled out so this file
// compiles against main for the red proof.
const displayEvent = "credential.displayed_out_of_band"

// withDisplayOutage puts a credential.displayed_out_of_band outage in front of
// c's storage and returns it disarmed.
func withDisplayOutage(c *KeyorixCore) *auditOutage {
	o := &auditOutage{}
	c.storage = failAuditTxStorage(c.storage, o)
	return o
}

func TestCredentialDisplay_ReissueOTP_AuditOutageIssuesNoPassword(t *testing.T) {
	f := newReissueFixture(t)
	ctx := context.Background()
	o := withDisplayOutage(f.c)
	before := f.reload(t, f.target.ID).PasswordHash

	o.arm(displayEvent)
	res, err := f.c.ReissueOneTimePassword(ctx, f.admin.ID, f.target.ID)
	fired := o.fired()
	o.arm("")

	require.Positive(t, fired, "the reissue never wrote its display record")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "a reissue whose display record was refused must not report success")
	require.Nil(t, res, "no one-time password may be handed out without its display record")
	assert.Equal(t, before, f.reload(t, f.target.ID).PasswordHash,
		"the new password must roll back with its display record: nobody would ever know it")
	assert.Empty(t, f.auditDescriptions(t, EventUserOneTimePasswordReissued), "no reissue row for a password that was not issued")

	// The audit log is back: the reissue goes through and its password works.
	res, err = f.c.ReissueOneTimePassword(ctx, f.admin.ID, f.target.ID)
	require.NoError(t, err)
	require.NotNil(t, res)
	_, _, err = f.c.Login(ctx, &LoginRequest{Username: f.target.Username, Password: res.OTPValue})
	require.NoError(t, err, "the reissued one-time password logs in")
	assert.Len(t, f.auditDescriptions(t, displayEvent), 1)
}

func TestCredentialDisplay_ApproveMFAReset_AuditOutageResetsNothing(t *testing.T) {
	f := newMFAResetFixture(t)
	ctx := context.Background()
	req := f.request(t)
	o := withDisplayOutage(f.c)

	o.arm(displayEvent)
	res, err := f.c.ApproveMFAReset(ctx, f.b.ID, false, req.ID, f.code(t, f.b.ID))
	fired := o.fired()
	o.arm("")

	require.Positive(t, fired, "the approval never wrote its display record")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "an approval whose display record was refused must not report success")
	require.Nil(t, res, "no one-time password may be handed out without its display record")
	f.assertTargetIntact(t)
	assert.Equal(t, models.MFAResetStatusPending, f.requestStatus(t, req.ID), "the request stays approvable")
	assert.Zero(t, f.auditCount(t, EventMFAReset))

	res, err = f.c.ApproveMFAReset(ctx, f.b.ID, false, req.ID, f.code(t, f.b.ID))
	require.NoError(t, err, "approvable once the audit log is back")
	require.NotEmpty(t, res.OneTimePassword)
	assert.Equal(t, 1, f.auditCount(t, displayEvent))
}

func TestCredentialDisplay_CreateUserWithOTP_AuditOutageWithholdsPasswordAndReissueReplacesIt(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	admin, err := st.GetUserByUsername(ctx, "admin")
	require.NoError(t, err)
	o := withDisplayOutage(c)

	o.arm(displayEvent)
	user, res, err := c.CreateUserWithOneTimePassword(ctx, &CreateUserRequest{
		Username: "otp-withheld", Email: "otp-withheld@example.com", DisplayName: "OTP Withheld",
	}, admin.ID, false)
	fired := o.fired()
	o.arm("")

	require.Positive(t, fired, "the create never wrote its display record")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "the caller must be told the password was withheld")
	require.Nil(t, res, "no one-time password may be handed out without its display record")
	require.NotNil(t, user, "the account exists and is returned, so the admin can reissue")

	// Nobody saw the committed password, and the account can only change it.
	stranded, err := st.GetUser(ctx, user.ID)
	require.NoError(t, err)
	assert.Equal(t, AccountPasswordResetRequired, stranded.AccountState)

	// Re-issue invalidates it: a new hash replaces the one nobody saw, and the new
	// password logs in.
	re, err := c.ReissueOneTimePassword(ctx, admin.ID, user.ID)
	require.NoError(t, err)
	after, err := st.GetUser(ctx, user.ID)
	require.NoError(t, err)
	assert.NotEqual(t, stranded.PasswordHash, after.PasswordHash, "the reissue must replace the withheld password")
	require.NoError(t, bcrypt.CompareHashAndPassword([]byte(after.PasswordHash), []byte(re.OTPValue)))
	_, _, err = c.Login(ctx, &LoginRequest{Username: "otp-withheld", Password: re.OTPValue})
	require.NoError(t, err)
}

func TestCredentialDisplay_SetupLink_AuditOutageWithholdsLinkAndResendSupersedesIt(t *testing.T) {
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	admin, err := st.GetUserByUsername(ctx, "admin")
	require.NoError(t, err)
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	c.SetCredentialDelivery(nil, testBaseURL) // out of band: the link is shown to the admin
	o := withDisplayOutage(c)
	var minted []uint
	c.storage = hooked(c.storage, &storeHooks{
		WrapTx: true,
		CreateSetupToken: func(next storage.Storage, ctx context.Context, tok *models.SetupToken) (*models.SetupToken, error) {
			out, err := next.CreateSetupToken(ctx, tok)
			if err == nil {
				minted = append(minted, out.ID)
			}
			return out, err
		},
	})

	o.arm(displayEvent)
	user, prov, err := c.CreateUserWithSetupLink(ctx, &CreateUserRequest{
		Username: "link-withheld", Email: "link-withheld@example.com", DisplayName: "Link Withheld",
	}, admin.ID, false)
	fired := o.fired()
	o.arm("")

	require.Positive(t, fired, "the provision never wrote its display record")
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "the caller must be told the link was withheld")
	require.Nil(t, prov, "no setup link may be handed out without its display record")
	require.NotNil(t, user)
	require.Len(t, minted, 1)
	withheld := minted[0]

	// The resend (after the throttle's minimum interval) supersedes the withheld
	// token, so the link nobody saw can never be consumed.
	now = now.Add(resendMinInterval + time.Second)
	res, err := c.ResendAccountSetupLink(ctx, user.ID, admin.ID)
	require.NoError(t, err)
	require.NotEmpty(t, res.LinkForAdmin)
	tok, err := st.GetSetupTokenByID(ctx, withheld)
	require.NoError(t, err)
	assert.Equal(t, SetupTokenSuperseded, tok.State, "the withheld link must be dead once a new one is issued")
}
