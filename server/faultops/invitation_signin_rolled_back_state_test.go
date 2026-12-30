package faultops

// The end state pinned by the post_auth_setup_consume_invitation_createsession
// effect-then-error exclusion (AUDIT-INVENTORY-REPRO-1 item 2). The two tables it
// excludes are invisible to oracle (d) otherwise, and no real run reaches the
// rejecting branches today (main delivered a landed session, HEAD rolls it back), so
// each branch is watched failing here on a hand-built snapshot.

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func invitationSignInSnapshot(sessions, attempts []string) dbSnapshot {
	return dbSnapshot{Tables: map[string]tableSnapshot{
		"Session":      {Table: "Session", Rows: sessions},
		"LoginAttempt": {Table: "LoginAttempt", Rows: attempts},
	}}
}

func TestInvitationSignInRolledBack_PinsNoSessionAndOneSlot(t *testing.T) {
	before := invitationSignInSnapshot([]string{`{"id":1}`}, []string{`{"id":1}`})
	cases := []struct {
		name   string
		after  dbSnapshot
		reject bool
	}{
		{"rolled back, slot charged", invitationSignInSnapshot([]string{`{"id":1}`}, []string{`{"id":1}`, `{"id":2}`}), false},
		{"rolled back, no slot", invitationSignInSnapshot([]string{`{"id":1}`}, []string{`{"id":1}`}), false},
		{"session survived", invitationSignInSnapshot([]string{`{"id":1}`, `{"id":2}`}, []string{`{"id":1}`}), true},
		{"prior session gone", invitationSignInSnapshot(nil, []string{`{"id":1}`}), true},
		{"prior attempt gone", invitationSignInSnapshot([]string{`{"id":1}`}, nil), true},
		{"two slots charged", invitationSignInSnapshot([]string{`{"id":1}`}, []string{`{"id":1}`, `{"id":2}`, `{"id":3}`}), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason := invitationSignInRolledBack(before, tc.after)
			if tc.reject {
				require.NotEmpty(t, reason)
			} else {
				require.Empty(t, reason)
			}
		})
	}
}
