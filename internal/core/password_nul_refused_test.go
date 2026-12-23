package core

// Issue #5812: server/middleware/reject_nul.go answers 400 for a NUL anywhere in
// a JSON body. A password containing NUL, set through a path that body check does
// not stop first (setup/consume, system/init), could never be sent again as the
// current_password of change-password or a re-auth, so the account was stuck.
// The policy now refuses a NUL on every set path.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const nulPw = "Str0ng!Passw0rd\x00-2026"

func TestCompleteSetup_NULPasswordIsRefusedAndTheLinkStaysUsable(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	const email = "nulinvitee@example.com"
	const rawToken = setupPrefix + "nul-password-invite-1"

	proj, err := st.CreateProject(ctx, &models.Project{Name: "nul-pw", Description: "d"})
	require.NoError(t, err)
	inviteAcceptFixture(t, c, st, proj.ID, 1, email, rawToken)

	_, err = c.CompleteSetup(ctx, rawToken, nulPw, "ua", "1.2.3.4")
	require.ErrorIs(t, err, ErrInvalidSetupPassword)
	requirePolicyRefusal(t, err, "not contain a NUL")
	_, gerr := c.GetUserByEmail(ctx, email)
	require.Error(t, gerr, "a refused password must not leave an account behind")

	// The same link still works with a good password, and that account can then
	// change its password: nothing is stuck.
	_, err = c.CompleteSetup(ctx, rawToken, strongPw, "ua", "1.2.3.4")
	require.NoError(t, err)
	u, err := c.GetUserByEmail(ctx, email)
	require.NoError(t, err)
	require.NoError(t, c.ChangePassword(ctx, u.ID, strongPw, "An0ther!Passw0rd-2027", ""))
}

func TestBootstrapSystem_NULPasswordIsRefusedAndKeepsTheToken(t *testing.T) {
	t.Parallel()
	c, _ := newBootstrappedCoreNoAdmin(t)
	c.SetBootstrapToken("tok")
	_, err := c.BootstrapSystem(context.Background(), &BootstrapRequest{
		Username: "rootadmin", Email: "rootadmin@example.com", Password: "Zq7!Bootstrap\x00-Pwd-2026", Token: "tok",
	})
	requirePolicyRefusal(t, err, "not contain a NUL")

	_, err = c.BootstrapSystem(context.Background(), &BootstrapRequest{
		Username: "rootadmin", Email: "rootadmin@example.com", Password: strongPw, Token: "tok",
	})
	require.NoError(t, err)
}

func TestCreateUserAndChangePassword_NULPasswordIsRefused(t *testing.T) {
	t.Parallel()
	c, _ := newBootstrappedCore(t)
	ctx := context.Background()

	_, err := c.CreateUser(ctx, &CreateUserRequest{
		Username: "dave", Email: "dave@example.com", DisplayName: "Dave", Password: nulPw,
	})
	requirePolicyRefusal(t, err, "not contain a NUL")

	u, err := c.CreateUser(ctx, &CreateUserRequest{
		Username: "erin", Email: "erin@example.com", DisplayName: "Erin", Password: strongPw,
	})
	require.NoError(t, err)
	err = c.ChangePassword(ctx, u.ID, strongPw, nulPw, "")
	requirePolicyRefusal(t, err, "not contain a NUL")
	assert.NoError(t, c.ChangePassword(ctx, u.ID, strongPw, "An0ther!Passw0rd-2027", ""), "the old password still works after the refusal")
}
