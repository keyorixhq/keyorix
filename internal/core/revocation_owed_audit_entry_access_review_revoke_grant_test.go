package core

import (
	"context"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// FIX-AUDIT-OUTAGE-NARROWING-1 (G17): an access-review revoke outside a campaign
// already owed its role.removed row; its access_review.revoked row is owed too, from
// the same transaction. Red before: that row was appended best effort after the
// commit and discarded when the append failed, with nothing queued.
func init() {
	registerRevKind(revKind{
		name: "revoke-access-review-grant",
		prepare: func(w *satWorld) any {
			return w.newUser("rev-arg", "project_viewer")
		},
		mutate: func(w *satWorld, c *KeyorixCore, s any) error {
			return c.RevokeAccessReviewGrant(context.Background(), w.f.adminID, w.f.projectID, AccessReviewDecision{
				Source: "role", PrincipalType: "user", PrincipalID: s.(*models.User).ID, RoleID: w.viewerRole.ID,
			})
		},
	})
}
