package core

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each state change of a secret-scoped access request leaves exactly one audit row of its own
// event type, and a refused resolution leaves none. Added with the authzdiff R2 binding, which
// does not verify audit rows (INV-AUTHZDIFF-v5r1-secret-access-requests).
func TestSecretAccessRequest_AuditRowPerTransition(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	secretID, requesterID, approverID, _ := seedClassificationGateFixture(t, st, ClassificationRestricted)
	ctx := context.Background()
	count := func(ev string) int {
		events, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{Action: &ev, Page: 1, PageSize: 100})
		require.NoError(t, err)
		return len(events)
	}

	// create
	req1, err := c.RequestSecretAccess(ctx, secretID, requesterID, "need it")
	require.NoError(t, err)
	assert.Equal(t, 1, count("access_request.secret_created"))

	// a refused duplicate writes no second row
	_, err = c.RequestSecretAccess(ctx, secretID, requesterID, "again")
	require.Error(t, err)
	assert.Equal(t, 1, count("access_request.secret_created"))

	// a non-admin resolver is refused and writes nothing
	_, err = c.ApproveSecretAccessRequest(ctx, req1.ID, requesterID)
	require.ErrorIs(t, err, ErrAccessRequestNotFound)
	assert.Equal(t, 0, count("access_request.secret_approved"))

	// approve
	_, err = c.ApproveSecretAccessRequest(ctx, req1.ID, approverID)
	require.NoError(t, err)
	assert.Equal(t, 1, count("access_request.secret_approved"))

	// a second approval of the same request is refused and writes nothing
	_, err = c.ApproveSecretAccessRequest(ctx, req1.ID, approverID)
	require.Error(t, err)
	assert.Equal(t, 1, count("access_request.secret_approved"))
}

func TestSecretAccessRequest_RejectAndWithdrawAuditRows(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	secretID, requesterID, approverID, _ := seedClassificationGateFixture(t, st, ClassificationRestricted)
	ctx := context.Background()
	count := func(ev string) int {
		events, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{Action: &ev, Page: 1, PageSize: 100})
		require.NoError(t, err)
		return len(events)
	}

	req, err := c.RequestSecretAccess(ctx, secretID, requesterID, "need it")
	require.NoError(t, err)
	_, err = c.RejectSecretAccessRequest(ctx, req.ID, approverID, 0, "no")
	require.NoError(t, err)
	assert.Equal(t, 1, count("access_request.rejected"))

	req2, err := c.RequestSecretAccess(ctx, secretID, requesterID, "second try")
	require.NoError(t, err)
	// someone else's withdraw is refused and writes nothing
	require.Error(t, c.WithdrawAccessRequest(ctx, req2.ID, approverID))
	assert.Equal(t, 0, count("access_request.withdrawn"))
	require.NoError(t, c.WithdrawAccessRequest(ctx, req2.ID, requesterID))
	assert.Equal(t, 1, count("access_request.withdrawn"))
}

// A pending request past its TTL can no longer be approved, and the read gate stays closed.
func TestSecretAccessRequest_ExpiredPendingCannotBeApproved(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	secretID, requesterID, approverID, _ := seedClassificationGateFixture(t, st, ClassificationRestricted)
	ctx := context.Background()
	c.SetClassificationRestrictedRequiresApproval(true)

	req, err := c.RequestSecretAccess(ctx, secretID, requesterID, "need it")
	require.NoError(t, err)
	c.now = func() time.Time { return time.Now().Add(accessRequestTTL + time.Hour) }
	_, err = c.ApproveSecretAccessRequest(ctx, req.ID, approverID)
	require.ErrorContains(t, err, "expired", "an expired request must not be approvable")
	c.now = time.Now
	_, err = c.GetSecretValueWithPermissionCheck(ctx, secretID, requesterID)
	require.Error(t, err, "the restricted read gate stays closed")
}

// A request that does not exist and a request the caller may not resolve are the same answer,
// down to the error identity: errors.Is must not tell them apart (AUTHZ-ORACLE-1).
func TestSecretAccessRequest_MissingAndForbiddenAreIndistinguishable(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	secretID, requesterID, approverID, _ := seedClassificationGateFixture(t, st, ClassificationRestricted)
	ctx := context.Background()
	req, err := c.RequestSecretAccess(ctx, secretID, requesterID, "need it")
	require.NoError(t, err)

	const missingID = 987654
	_, errMissing := c.ApproveSecretAccessRequest(ctx, missingID, approverID)
	_, errForbidden := c.ApproveSecretAccessRequest(ctx, req.ID, requesterID)
	for name, e := range map[string]error{"approve missing": errMissing, "approve forbidden": errForbidden} {
		require.ErrorIs(t, e, ErrAccessRequestNotFound, name)
	}
	assert.Equal(t, errMissing.Error(), errForbidden.Error())

	_, errGet := c.GetSecretAccessRequest(ctx, missingID, approverID)
	require.ErrorIs(t, errGet, ErrAccessRequestNotFound)
}
