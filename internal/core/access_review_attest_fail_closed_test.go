package core

// access_review_attest_fail_closed_test.go — FIX-AUDIT-OUTAGE-NARROWING-1 (G17).
//
// An attestation outside a campaign changes no grant: its access_review.attested
// row is the whole of what it records, so a refused row must fail the call with
// ErrMutationAuditUnavailable, as the campaign's attest does since #4718. Red on
// main: the row was appended best effort after the checks and the call reported
// success with no evidence written. The revoke half is owed and runs in the owed
// matrix (revocation_owed_audit_entry_access_review_revoke_grant_test.go).
// SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestAccessReviewAttestGrant_AuditOutage_FailsClosed(t *testing.T) {
	runGovRowKinds(t, []govRowKind{{
		name: "attest-access-review-grant", eventType: EventAccessReviewAttested,
		setup: func(w *govWorld, tag string) govTarget {
			u := w.f.user("arat-"+tag, "project_viewer")
			viewer, err := w.c.Storage().GetRoleByName(w.ctx, "project_viewer")
			require.NoError(w.t, err)
			// The attestation's only effect is its row: "committed" is that row,
			// for this principal, existing.
			attested := func() bool {
				desc := fmt.Sprintf("access review: attested role grant for user %d", u.ID)
				return w.count(&models.AuditEvent{}, "event_type = ? AND description = ?", EventAccessReviewAttested, desc) > 0
			}
			return govTarget{
				mutate: func() error {
					return w.c.AttestAccessReviewGrant(w.ctx, w.f.adminID, w.f.projectID, AccessReviewDecision{
						Source: "role", PrincipalType: "user", PrincipalID: u.ID, RoleID: viewer.ID,
					})
				},
				committed: attested,
			}
		},
	}})
}
