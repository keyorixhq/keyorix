package core

// setup_consume_landing_sentinel_test.go — FAULTOPS-CANCEL-1 item 2: each
// outcome of a faulted password-setup grant (setup_consume_landing_test.go)
// carries its own sentinel, so a caller can tell "applied, session not
// delivered" and "unknown" from "not applied" without parsing text. SQLite
// always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupConsumeLanding_EachOutcomeHasItsSentinel(t *testing.T) {
	cases := []struct {
		name    string
		outcome grantOutcome
		want    error // nil: neither new sentinel
	}{
		{"not landed", grantRolledBack, nil},
		{"landed, client gone", grantCommitsLostAckClientGone, ErrSetupAppliedSessionUndelivered},
		{"unknown", grantCommitsLostAckReadBackFails, ErrSetupOutcomeUnknown},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
				_, _, _, err := consumeWithFaultedGrant(t, w, "landing-sentinel-"+string(rune('a'+i)), tc.outcome)
				require.ErrorIs(t, err, ErrSetupPostVerdict)
				for _, s := range []error{ErrSetupAppliedSessionUndelivered, ErrSetupOutcomeUnknown} {
					assert.Equal(t, s == tc.want, errors.Is(err, s), "errors.Is(err, %q) for %s: %v", s, tc.name, err)
				}
			})
		})
	}
}

// Every message setupConsumeErrorMessage can return is distinct, and only the
// not-landed one says nothing was granted. LogSetupConsumeError's sentinel to
// verdict mapping is driven end to end by setup_consume_landing_test.go.
func TestSetupConsumeErrorMessage_FollowsTheSentinel(t *testing.T) {
	applied := setupConsumeErrorMessage(true, false)
	unknown := setupConsumeErrorMessage(false, true)
	plain := setupConsumeErrorMessage(false, false)
	assert.NotEqual(t, applied, unknown)
	assert.NotEqual(t, applied, plain)
	assert.NotEqual(t, unknown, plain)
	for _, m := range []string{applied, unknown} {
		assert.False(t, strings.Contains(m, "nothing granted"), m)
	}
	assert.Contains(t, plain, "nothing granted")
}
