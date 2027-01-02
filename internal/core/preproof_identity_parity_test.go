package core

import (
	"context"
	"errors"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/kdfmeter"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// blockedAccountVariant is one way an account is blocked from logging in
// (INV-CORE-preproof-blocked-account-answers-like-unknown): the account_state
// and is_active pair an admin action, a suspension or a SCIM deactivation
// leaves behind.
type blockedAccountVariant struct {
	name   string
	state  string
	active bool
}

var blockedAccountVariants = []blockedAccountVariant{
	{"suspended", AccountSuspended, true},
	{"deprovisioned", AccountDeprovisioned, true},
	{"is_active_false", AccountActive, false},
	// What scim.go leaves after active=false (deprovisioned + is_active false).
	{"scim_deactivated", AccountDeprovisioned, false},
	// SCIM deactivation of an account in a forced-reset state keeps the state.
	{"scim_deactivated_reset_required", AccountPasswordResetRequired, false},
}

// TestPreProofPasswordLogin_BlockedAnswersLikeUnknown: before the password is
// proved, a blocked account answers a wrong password exactly like a username
// that names no account (same error text, not "not evaluated", no user, one
// KDF compare), and is counted toward the lockout exactly like an active
// account (the existence asymmetry of INV-CORE-login-kdf-cost-is-existence-balanced
// is the accepted one; the state adds none). SQLite always, PostgreSQL when
// KEYORIX_TEST_PG_DSN is set. Not parallel: it installs the process-wide KDF
// observer.
func TestPreProofPasswordLogin_BlockedAnswersLikeUnknown(t *testing.T) {
	SetBcryptCostForTesting(bcrypt.MinCost)
	var compares int
	prev := kdfmeter.SetObserver(func(op kdfmeter.Op) {
		if op == kdfmeter.OpCompare {
			compares++
		}
	})
	t.Cleanup(func() { kdfmeter.SetObserver(prev) })

	const wrong = "Wrong#Password1!"
	for _, w := range fuzzworld.Worlds(t, "aos1login", ":memory:", 1) {
		t.Run(string(w.Backend), func(t *testing.T) {
			if err := w.Reset([]string{"users"}); err != nil {
				t.Fatal(err)
			}
			seed := func(id uint, uname, state string, active bool) {
				folded, err := identity.NewFoldedName(uname)
				require.NoError(t, err)
				require.NoError(t, w.DB.Create(&models.User{
					ID: id, Username: uname, UsernameFolded: folded.Folded(),
					Email: uname + "@x.io", EmailFolded: uname + "@x.io",
					PasswordHash: kdfEnumKnownHash, IsActive: active, AccountState: state,
				}).Error)
			}
			seed(1, "active", AccountActive, true)
			for i, v := range blockedAccountVariants {
				seed(uint(10+i), v.name, v.state, v.active)
			}
			c := newKDFEnumCore(w)
			ctx := context.Background()

			attempt := func(uname string) (string, int) {
				t.Helper()
				compares = 0
				u, err := c.VerifyPasswordCredentials(ctx, uname, wrong)
				require.Error(t, err, uname)
				assert.Nil(t, u, uname)
				assert.False(t, errors.Is(err, ErrLoginNotEvaluated), "%s: a wrong password is evaluated", uname)
				return err.Error(), compares
			}
			failures := func(uname string) int {
				t.Helper()
				var u models.User
				require.NoError(t, w.DB.Where("username = ?", uname).First(&u).Error)
				return u.FailedLoginAttempts
			}

			unknownText, unknownCompares := attempt("nobody")
			activeText, activeCompares := attempt("active")
			require.Equal(t, unknownText, activeText)
			require.Equal(t, 1, unknownCompares)
			require.Equal(t, unknownCompares, activeCompares)
			require.Equal(t, 1, failures("active"), "the wrong password must be counted, or the accounting comparison below is vacuous")
			for _, v := range blockedAccountVariants {
				text, n := attempt(v.name)
				assert.Equal(t, unknownText, text, "%s: blocked account must answer like an unknown username", v.name)
				assert.NotContains(t, text, "not active", v.name)
				assert.NotContains(t, text, "suspended", v.name)
				assert.Equal(t, unknownCompares, n, "%s: KDF cost must match the unknown username", v.name)
				assert.Equal(t, failures("active"), failures(v.name), "%s: lockout accounting must match an active account", v.name)
			}
		})
	}
}

// TestPreProofPasswordlessLogin_BlockedAnswersLikeUnknown: a discoverable
// passkey login proves nothing until the assertion verifies, and the account
// state is checked only after it does. A blocked account presenting a
// credential that is not its own is refused with the same error text and the
// same webauthn.failed row (no user id) as an active account doing the same,
// and with the same row as a handle that names no account. The core error of
// the unknown-handle case names the failed lookup; the transport renders every
// passwordless failure as one text (handlers/webauthn.go), so that difference
// is existence by numeric id, not state, and never reaches the caller.
func TestPreProofPasswordlessLogin_BlockedAnswersLikeUnknown(t *testing.T) {
	t.Parallel()
	type outcome struct {
		text   string
		user   *models.User
		failed []models.AuditEvent
	}
	try := func(t *testing.T, handle uint, block *blockedAccountVariant) outcome {
		t.Helper()
		c, db := newWebAuthnSpecTestCore(t)
		ctx := context.Background()
		seedSpecCredential(t, c, db, 1)
		if block != nil {
			require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).
				Updates(map[string]any{"account_state": block.state, "is_active": block.active}).Error)
		}
		parsed, challenge := specLoginAssertion(t)
		parsed.Response.UserHandle = specWebAuthnID(handle)
		parsed.RawID = []byte("some-other-credential-id-entirely")
		token, err := c.storeWebAuthnSession(ctx, 0, "passwordless", &webauthn.SessionData{Challenge: challenge})
		require.NoError(t, err)

		_, u, _, err := c.FinishWebAuthnPasswordlessLogin(ctx, token, "test-agent", "203.0.113.5", parsed)
		require.Error(t, err)
		var rows []models.AuditEvent
		require.NoError(t, db.Where("event_type = ?", "webauthn.failed").Find(&rows).Error)
		return outcome{text: err.Error(), user: u, failed: rows}
	}
	sameRow := func(t *testing.T, name string, got, want outcome) {
		t.Helper()
		require.Len(t, got.failed, 1, name)
		require.Len(t, want.failed, 1, name)
		assert.Nil(t, got.failed[0].UserID, "%s: the failed row must not name the account", name)
		assert.Equal(t, want.failed[0].Description, got.failed[0].Description, name)
		assert.Nil(t, got.user, name)
	}

	unknown := try(t, 999, nil)
	active := try(t, 1, nil)
	sameRow(t, "active", active, unknown)
	for _, v := range blockedAccountVariants {
		t.Run(v.name, func(t *testing.T) {
			got := try(t, 1, &v)
			assert.Equal(t, active.text, got.text, "blocked account must answer like an active one with the same wrong credential")
			assert.NotContains(t, got.text, "not active")
			assert.NotContains(t, got.text, "suspended")
			sameRow(t, v.name, got, unknown)
		})
	}
}
