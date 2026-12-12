package core

// account_setup_end_owed_test.go — FIX-AUDIT-OUTAGE-NARROWING-1 (G20).
//
// EndSetupSessionIfComplete ends every session of an account whose setup-only
// session has nothing left to do. Ending sessions narrows access (ADR-112
// Amendment 9, rules 2 and 9): it is never blocked by the audit log, and its
// account.setup_completed row is owed from the transaction that deletes the
// sessions. Red on main: the row was appended best effort after the deletion, so
// with the audit log refusing it the run below sees neither a row nor a pending
// record. Real storage; SQLite always, PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestEndSetupSession_AuditOutage_RowOwed(t *testing.T) {
	runGovRowKinds(t, []govRowKind{{
		name: "end-setup-session", eventType: EventAccountSetupCompleted, owed: true,
		setup: func(w *govWorld, tag string) govTarget {
			u := w.f.user("setup-end-"+tag, "")
			token := "setup-end-token-" + tag
			sess := &models.Session{UserID: u.ID, SessionToken: sha256Hex(token), SetupOnly: true,
				CreatedAt: time.Now()}
			require.NoError(w.t, w.f.dbA.Create(sess).Error)
			return govTarget{
				mutate: func() error {
					require.True(w.t, w.c.EndSetupSessionIfComplete(w.ctx, u.ID, token))
					return nil
				},
				committed: func() bool {
					var n int64
					require.NoError(w.t, w.f.dbA.Model(&models.Session{}).Where("user_id = ?", u.ID).Count(&n).Error)
					return n == 0
				},
			}
		},
	}})
}
