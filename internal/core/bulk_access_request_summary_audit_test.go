package core

// bulk_access_request_summary_audit_test.go — AUDIT-INVENTORY-REPRO-1 item 3.
//
// BulkApproveAccessRequests / BulkRejectAccessRequests write their
// access_request.bulk_*_attempted summary best effort after the loop. That is
// deliberate: the summary changes nothing, and every request in the batch is
// decided by the single-request path, each in its own transaction with its own row
// (an approval fails closed with access_request.approved, a rejection owes
// access_request.rejected). These pin that a refused summary hides no decision and
// that a refused per-request row decides that request the way the single path does.
// The bulk functions commit nothing through storage themselves, so the post-commit
// discard guard has no hit for them and they need no audit-discard exemption.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// bulkRequests seeds n pending project_viewer requests in the fixture project, one
// requester each, and returns their IDs and requesters.
func (w *govWorld) bulkRequests(prefix string, n int) ([]uint, []uint) {
	w.t.Helper()
	ids, users := make([]uint, 0, n), make([]uint, 0, n)
	for i := range n {
		u := w.f.user(prefix+string(rune('a'+i)), "")
		req, err := w.c.Storage().CreateAccessRequest(w.ctx, &models.AccessRequest{
			ProjectID: w.f.projectID, UserID: u.ID, SuggestedRole: "project_viewer",
			State: AccessRequestPending, CreatedAt: time.Now(),
		})
		require.NoError(w.t, err)
		ids, users = append(ids, req.ID), append(users, u.ID)
	}
	return ids, users
}

func (w *govWorld) requestState(id uint) string {
	w.t.Helper()
	req, err := w.c.Storage().GetAccessRequest(w.ctx, id)
	require.NoError(w.t, err)
	return req.State
}

func (w *govWorld) hasProjectRole(userID uint) bool {
	w.t.Helper()
	ids, err := w.c.Storage().GetUserRoleIDsExact(w.ctx, userID, Scope{ProjectID: w.f.projectID})
	require.NoError(w.t, err)
	return len(ids) > 0
}

func TestBulkApprove_SummaryRowRefused_EveryApprovalKeepsItsOwnRow(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		ids, users := w.bulkRequests("bulk-ap-sum-", 2)
		w.outage.arm("access_request.bulk_approve_attempted")
		res, err := w.c.BulkApproveAccessRequests(w.ctx, ids, w.f.adminID, 0)
		fired := w.outage.fired()
		w.outage.arm("")
		require.NoError(t, err)
		require.Positive(t, fired, "the bulk approve never appended its summary")
		require.ElementsMatch(t, ids, res.Approved)
		require.Zero(t, w.rows("access_request.bulk_approve_attempted"), "the summary is best effort")
		require.EqualValues(t, 2, w.rows("access_request.approved"), "each approval committed with its own row")
		for i, id := range ids {
			require.Equal(t, AccessRequestApproved, w.requestState(id))
			require.True(t, w.hasProjectRole(users[i]))
		}
		w.verifyChain()
	})
}

func TestBulkApprove_PerRequestRowRefused_NothingGranted(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		ids, users := w.bulkRequests("bulk-ap-req-", 2)
		w.outage.arm("access_request.approved")
		res, err := w.c.BulkApproveAccessRequests(w.ctx, ids, w.f.adminID, 0)
		fired := w.outage.fired()
		w.outage.arm("")
		require.NoError(t, err)
		require.Positive(t, fired, "no approval appended access_request.approved")
		require.Empty(t, res.Approved, "an approval whose row was refused is reported failed")
		require.Len(t, res.Failed, 2)
		require.Zero(t, w.rows("access_request.approved"))
		for i, id := range ids {
			require.Equal(t, AccessRequestPending, w.requestState(id), "the approval rolled back with its row")
			require.False(t, w.hasProjectRole(users[i]), "no role without its access_request.approved row")
		}
		require.EqualValues(t, 1, w.rows("access_request.bulk_approve_attempted"), "the summary still records the attempt")
		w.verifyChain()
	})
}

func TestBulkReject_SummaryRowRefused_EveryRejectionKeepsItsOwnRow(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		ids, _ := w.bulkRequests("bulk-rj-sum-", 2)
		w.outage.arm("access_request.bulk_reject_attempted")
		res, err := w.c.BulkRejectAccessRequests(w.ctx, ids, w.f.adminID, 0, "not needed")
		fired := w.outage.fired()
		w.outage.arm("")
		require.NoError(t, err)
		require.Positive(t, fired, "the bulk reject never appended its summary")
		require.ElementsMatch(t, ids, res.Rejected)
		require.Zero(t, w.rows("access_request.bulk_reject_attempted"), "the summary is best effort")
		require.EqualValues(t, 2, w.rows("access_request.rejected"), "each rejection committed with its own row")
		for _, id := range ids {
			require.Equal(t, AccessRequestRejected, w.requestState(id))
		}
		w.verifyChain()
	})
}

func TestBulkReject_PerRequestRowRefused_RejectedAndRowOwed(t *testing.T) {
	runSessionAuditRows(t, func(t *testing.T, w *govWorld) {
		ids, _ := w.bulkRequests("bulk-rj-req-", 2)
		pendingBefore := w.pending("access_request.rejected")
		w.outage.arm("access_request.rejected")
		res, err := w.c.BulkRejectAccessRequests(w.ctx, ids, w.f.adminID, 0, "not needed")
		fired := w.outage.fired()
		w.outage.arm("")
		require.NoError(t, err)
		require.Positive(t, fired, "no rejection appended access_request.rejected")
		require.ElementsMatch(t, ids, res.Rejected, "a rejection is narrowing: never blocked by the audit log")
		require.Zero(t, w.rows("access_request.rejected"))
		require.EqualValues(t, 2, w.pending("access_request.rejected")-pendingBefore, "each refused row is owed")
		for _, id := range ids {
			require.Equal(t, AccessRequestRejected, w.requestState(id))
		}
		w.verifyChain()
	})
}
