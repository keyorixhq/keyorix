package core

// setup_consume_error_row_sentinels_test.go — CORE-TAILS-DEC31-1 item 2. Every
// error the handler hands LogSetupConsumeError gets a setup_token.consume_error
// message that is true of its state: "nothing granted, the link still works" only
// when nothing was granted. An invitation accept whose account, grants and
// accepted invitation committed and only the automatic sign-in failed
// (ErrInvitationAcceptedSignInFailed) used to get that text. SQLite always;
// PostgreSQL with KEYORIX_TEST_PG_DSN (runSessionAuditRows).

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSetupConsumeErrorRow_NothingGrantedOnlyWhenNothingWasGranted(t *testing.T) {
	cases := []struct {
		name           string
		err            error
		nothingGranted bool
	}{
		{"post-verdict fault, nothing applied", fmt.Errorf("%w: storage failed", ErrSetupPostVerdict), true},
		{"applied, client gone", fmt.Errorf("%w: %w: x", ErrSetupPostVerdict, ErrSetupAppliedSessionUndelivered), false},
		{"outcome unknown", fmt.Errorf("%w: %w: x", ErrSetupPostVerdict, ErrSetupOutcomeUnknown), false},
		{"invitation accepted, sign-in failed", fmt.Errorf("%w: storage failed: x", ErrInvitationAcceptedSignInFailed), false},
	}
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		seen := map[string]string{}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				msg := w.consumeErrorRow(tc.err)
				if tc.nothingGranted {
					assert.Contains(t, msg, "nothing granted")
				} else {
					assert.NotContains(t, msg, "nothing granted", "the state is not nothing-granted: %s", tc.name)
					assert.NotContains(t, msg, "the link still works", "the link is spent or in doubt: %s", tc.name)
				}
				if prev, dup := seen[msg]; dup {
					t.Errorf("%q and %q write the same message: %s", prev, tc.name, msg)
				}
				seen[msg] = tc.name
			})
		}
	})
}
