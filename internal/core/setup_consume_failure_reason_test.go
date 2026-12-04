package core

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestLogSetupConsumeFailure_NamesTheReasonWithoutErrorText: setup_token.consume_failed names
// why the consume was refused, in fixed words chosen by errors.Is over the refusal sentinels,
// for refusals produced by the real consume path (unknown, expired, used link, an
// externally-managed account), and never repeats the error's text. An error with no
// sentinel gets a fixed generic reason (INV-CORE-audit-description-no-external-error-text).
func TestLogSetupConsumeFailure_NamesTheReasonWithoutErrorText(t *testing.T) {
	t.Parallel()
	const canary = "pq: value (canary-row-data-91c2) violates check constraint"
	cases := []struct {
		name   string
		mutate func(t *testing.T, db *gorm.DB)
		raw    string // token to present; "" = the fixture's token
		err    error  // used instead of a real consume when set
		want   string
	}{
		{name: "unknown link", raw: setupPrefix + "no-such-link", want: "refused: unknown link"},
		{name: "expired link", want: "refused: expired link", mutate: func(t *testing.T, db *gorm.DB) {
			// Through Save so the SetupToken BeforeSave hook (UTC) runs.
			var tok models.SetupToken
			require.NoError(t, db.Where("token_hash = ?", sha256Hex(setupAtomicRawToken)).First(&tok).Error)
			tok.ExpiresAt = time.Now().Add(-time.Hour)
			require.NoError(t, db.Save(&tok).Error)
		}},
		{name: "used link", want: "refused: link no longer active", mutate: func(t *testing.T, db *gorm.DB) {
			require.NoError(t, db.Model(&models.SetupToken{}).Where("token_hash = ?", sha256Hex(setupAtomicRawToken)).
				Update("state", SetupTokenConsumed).Error)
		}},
		{name: "external account", want: "refused: account managed by an external identity provider", mutate: func(t *testing.T, db *gorm.DB) {
			require.NoError(t, db.Model(&models.User{}).Where("id = ?", 1).Update("external_id", "idp|alice").Error)
		}},
		{name: "abandoned invitation accept", err: fmt.Errorf("%w: cleanup: %s", ErrInvitationAcceptAbandoned, canary),
			want: "refused: invitation accept failed after the account was created"},
		{name: "unclassified", err: errors.New(canary), want: "refused: an unclassified refusal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, db := newSetupAtomicCore(t, false)
			if tc.mutate != nil {
				tc.mutate(t, db)
			}
			err := tc.err
			if err == nil {
				raw := tc.raw
				if raw == "" {
					raw = setupAtomicRawToken
				}
				_, err = c.CompleteSetup(context.Background(), raw, setupAtomicNewPassword, "ua", "203.0.113.9")
				require.Error(t, err)
				require.NotErrorIs(t, err, ErrSetupPostVerdict, "a refusal, not a post-verdict fault")
			}

			c.LogSetupConsumeFailure(context.Background(), "203.0.113.9", err)

			var ev models.AuditEvent
			require.NoError(t, db.Where("event_type = ?", "setup_token.consume_failed").Order("id DESC").First(&ev).Error)
			assert.Contains(t, ev.Description, "setup link consume "+tc.want)
			assert.NotContains(t, ev.Description, err.Error(), "the error's text stays in the server log")
			assert.NotContains(t, ev.Description, "canary-row-data")
		})
	}
}
