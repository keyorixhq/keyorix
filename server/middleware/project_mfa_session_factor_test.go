package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core"
)

// F-037-1: the per-project MFA gate reads the session's own second factor, not
// the account's enrolment. An enrolled account's SSO session, or an
// impersonation session of an enrolled target, did no second factor on the
// session and must be blocked on a project that requires MFA. (The allowed
// case, a session whose login verified TOTP or WebAuthn, is in
// TestProjectMFABlocked and TestProjectsMFABlocked.)
func TestProjectMFABlocked_EnrolledAccountWithoutSessionSecondFactor(t *testing.T) {
	cs := newProjectMFACore(t)
	admin := uint(9)
	cases := []struct {
		name    string
		u       *UserContext
		blocked bool
	}{
		{"enrolled account, SSO session: BLOCKED",
			&UserContext{UserID: 1, ActorType: core.ActorTypeUser, SessionAuth: true, MFAEnabled: true}, true},
		{"enrolled target, impersonation session: BLOCKED",
			&UserContext{UserID: 1, ActorType: core.ActorTypeUser, SessionAuth: true, MFAEnabled: true, ImpersonatedBy: &admin}, true},
		{"PAT of an enrolled account: exempt as before",
			&UserContext{UserID: 1, ActorType: core.ActorTypeUser, SessionAuth: false, MFAEnabled: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.blocked, ProjectMFABlocked(reqWithUser(tc.u), cs, 1))
			assert.Equal(t, tc.blocked, ProjectsMFABlocked(reqWithUser(tc.u), cs, []uint{1, 2}))
		})
	}
}
