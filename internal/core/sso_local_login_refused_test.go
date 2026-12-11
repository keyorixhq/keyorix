package core

// JIT-OFFB-LOCAL-LOGIN-1 (docs/design/jit-offboarding.md §1 probe, §4(d) d3):
// an account in the sso: external-id scheme has no local login path unless it
// is a global administrator. This file uses only symbols that exist on main,
// so it is the red proof: on main every claimed account below signs in
// locally. sso_local_login_test.go holds the cases that need the new symbols.

import (
	"context"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// localLoginPath is one local login path for user 1 ("alice", a@b.com) of the
// MFA or WebAuthn spec harness. setup prepares a fresh core whose run completes
// that path once (a challenge or ceremony is single-use).
type localLoginPath struct {
	name  string
	setup func(t *testing.T) (c *KeyorixCore, db *gorm.DB, run func() error)
}

// migrateGroupTables adds the tables the global-admin check reads (it unions
// group-inherited roles and joins projects/environments for scope liveness);
// without them the check fails and every refusal below would be a storage
// error, not the rule.
func migrateGroupTables(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.AutoMigrate(&models.Project{}, &models.Environment{},
		&models.Group{}, &models.UserGroup{}, &models.GroupRole{}))
}

func localLoginPaths() []localLoginPath {
	return []localLoginPath{
		{name: "password", setup: func(t *testing.T) (*KeyorixCore, *gorm.DB, func() error) {
			c, db, _ := newMFATestCore(t)
			migrateGroupTables(t, db)
			return c, db, func() error {
				ctx := context.Background()
				if _, err := c.VerifyPasswordCredentials(ctx, "alice", mfaTestPassword); err != nil {
					return err
				}
				_, _, err := c.Login(ctx, &LoginRequest{Username: "alice", Password: mfaTestPassword})
				return err
			}
		}},
		{name: "totp", setup: func(t *testing.T) (*KeyorixCore, *gorm.DB, func() error) {
			c, db, fixed := newMFATestCore(t)
			migrateGroupTables(t, db)
			ctx := context.Background()
			_, secret, err := c.BeginMFAEnrollment(ctx, 1)
			require.NoError(t, err)
			actCode, err := totp.GenerateCode(secret, fixed.Add(-30*time.Second))
			require.NoError(t, err)
			_, err = c.ActivateMFA(ctx, 1, actCode, mfaTestPassword, "")
			require.NoError(t, err)
			// The challenge exists before the claim: the password step already
			// refuses a claimed account, so this is the claim-after-challenge race.
			ch, err := c.CreateMFAChallenge(ctx, 1)
			require.NoError(t, err)
			code, err := totp.GenerateCode(secret, fixed)
			require.NoError(t, err)
			return c, db, func() error {
				_, _, _, err := c.VerifyMFALogin(ctx, ch, code, "ua", "203.0.113.5")
				return err
			}
		}},
		{name: "webauthn-second-factor", setup: func(t *testing.T) (*KeyorixCore, *gorm.DB, func() error) {
			c, db := newWebAuthnSpecTestCore(t)
			migrateGroupTables(t, db)
			ctx := context.Background()
			seedSpecCredential(t, c, db, 1)
			ch, err := c.CreateMFAChallenge(ctx, 1)
			require.NoError(t, err)
			parsed, challenge := specLoginAssertion(t)
			token, err := c.storeWebAuthnSession(ctx, 1, "login", &webauthn.SessionData{Challenge: challenge, UserID: specWebAuthnID(1)})
			require.NoError(t, err)
			return c, db, func() error {
				_, _, _, err := c.FinishWebAuthnLogin(ctx, ch, token, "ua", "203.0.113.5", parsed)
				return err
			}
		}},
		{name: "webauthn-passwordless", setup: func(t *testing.T) (*KeyorixCore, *gorm.DB, func() error) {
			c, db := newWebAuthnSpecTestCore(t)
			migrateGroupTables(t, db)
			ctx := context.Background()
			seedSpecCredential(t, c, db, 1)
			parsed, challenge := specLoginAssertion(t)
			parsed.Response.UserHandle = specWebAuthnID(1)
			token, err := c.storeWebAuthnSession(ctx, 0, "passwordless", &webauthn.SessionData{Challenge: challenge})
			require.NoError(t, err)
			return c, db, func() error {
				_, _, _, err := c.FinishWebAuthnPasswordlessLogin(ctx, token, "ua", "203.0.113.5", parsed)
				return err
			}
		}},
	}
}

// claimBySSO links user 1 to an SSO identity through the real sign-in path:
// resolveSSOUser's verified-email fallback claims the native account and
// writes external_id = sso:okta:<sub>, leaving its password and factors.
func claimBySSO(t *testing.T, c *KeyorixCore, db *gorm.DB) {
	t.Helper()
	u, err := c.resolveSSOUser(context.Background(), "okta", "okta|alice", "a@b.com", true, "")
	require.NoError(t, err)
	require.NotNil(t, u)
	require.Equal(t, uint(1), u.ID, "the claim resolves the existing native account")
	require.Equal(t, ssoExternalID("okta", "okta|alice"), loadUser(t, db, 1).ExternalID)
}

func countSessions(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.Session{}).Count(&n).Error)
	return n
}

// TestSSOClaimedAccount_EveryLocalLoginPathRefused: a native account claimed
// by an SSO sign-in keeps its password, TOTP and passkeys, and every one of
// them used to mint a session after the IdP disabled the user (row L of the
// design note's timeline). Each path is first calibrated unclaimed, so a
// refusal below is the rule and not a broken harness.
func TestSSOClaimedAccount_EveryLocalLoginPathRefused(t *testing.T) {
	t.Parallel()
	for _, p := range localLoginPaths() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			_, db, run := p.setup(t)
			require.NoError(t, run(), "calibration: the unclaimed native account signs in on this path")
			require.Positive(t, countSessions(t, db))

			c, db, run := p.setup(t)
			claimBySSO(t, c, db)
			err := run()
			require.Error(t, err, "an SSO-claimed non-admin account must not sign in locally")
			require.EqualError(t, err, "invalid credentials",
				"the refusal reads like a wrong credential: it confirms neither the credential nor the IdP link")
			require.Zero(t, countSessions(t, db), "a refused local login leaves no session")
		})
	}
}
