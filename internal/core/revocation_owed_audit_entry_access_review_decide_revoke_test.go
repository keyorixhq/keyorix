package core

import (
	"context"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// FIX-AUDIT-OUTAGE-NARROWING-1 (G16): a campaign decision to revoke removes a grant,
// so it is never blocked by the audit log (ADR-112 Amendment 9, rule 2) and its rows
// (role.removed and access_review.revoked) are owed from the transaction that claims
// the item and removes the grant. Red before: the transaction wrote them best effort
// through a non-owing sink, so a refused append committed the revocation with no row
// and nothing queued to backfill it.
func init() {
	registerRevKind(revKind{
		name: "decide-access-review-item-revoke",
		prepare: func(w *satWorld) any {
			u := w.newUser("rev-arc", "project_viewer")
			campaign := &models.AccessReviewCampaign{ProjectID: w.f.projectID, Name: w.tag("rev-arc"), State: CampaignStateOpen, CreatedBy: w.f.adminID}
			require.NoError(w.t, w.db.Create(campaign).Error)
			item := &models.AccessReviewItem{
				CampaignID: campaign.ID, PrincipalType: "user", PrincipalID: u.ID, PrincipalName: u.Username,
				Source: "role", RoleID: w.viewerRole.ID, Decision: ReviewItemPending,
			}
			require.NoError(w.t, w.db.Create(item).Error)
			return [2]uint{campaign.ID, item.ID}
		},
		mutate: func(w *satWorld, c *KeyorixCore, s any) error {
			ids := s.([2]uint)
			return c.DecideAccessReviewItem(context.Background(), w.f.adminID, w.f.projectID, ids[0], ids[1], "revoke", "no longer needed")
		},
	})
}
