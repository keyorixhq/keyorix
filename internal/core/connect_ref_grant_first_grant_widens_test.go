package core

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/require"
)

// TestCreateConnectRefGrant_FirstGrantOpensDelegation_FailsClosed (#5067,
// REVIEW-5126-DEEP-1 F1): a project-scoped connector's FIRST ref-grant is not
// only a narrowing. With no grants, a caller who does not own the connector has
// no ADR-082 §F delegation path; the first grant opens one for every holder of
// the granted role. So during an audit outage it must not commit: the non-owner
// stays denied. The success leg proves the premise (the grant does let the
// non-owner read), so the outage leg asserts the effect, not only the error.
func TestCreateConnectRefGrant_FirstGrantOpensDelegation_FailsClosed(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { firstGrantOpensDelegation(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("postgres", func(t *testing.T) { firstGrantOpensDelegation(t, newGovWorld(t, newCTAReview(t))) })
}

func firstGrantOpensDelegation(t *testing.T, w *govWorld) {
	w.connectWorld() // "gov", owned by project w.f.projectID, no grants
	const borrowerRole, otherProject = 90502, 90503
	borrower := w.f.user("first-grant-borrower", "").ID
	// CreateUser's default role is global (ProjectID 0), which owns every
	// connector; drop it so the borrower is a plain other-project member.
	require.NoError(t, w.f.dbA.Where("user_id = ? AND project_id = 0", borrower).Delete(&models.UserRole{}).Error)
	seedRoleForUserAtProject(t, w.f.dbA, borrower, borrowerRole, "first-grant-borrower", otherProject)
	read := func() error {
		_, err := w.c.ReadFederatedSecret(w.ctx, ActorTypeUser, borrower, "gov", "prod/db")
		return err
	}
	require.ErrorIs(t, read(), ErrConnectUnknownConnector, "precondition: a non-owner cannot read a connector with no grants")

	w.outage.arm(EventConnectRefGrantCreate)
	_, err := w.c.CreateConnectRefGrant(w.ctx, w.f.adminID, borrowerRole, "gov", "prod/", nil)
	fired := w.outage.fired()
	w.outage.arm("")
	require.Positive(t, fired, "the create never appended its %s row", EventConnectRefGrantCreate)
	require.ErrorIs(t, err, ErrMutationAuditUnavailable, "the first grant widens access for non-owners: it must fail closed")
	var n int64
	require.NoError(t, w.f.dbA.Model(&models.ConnectRefGrant{}).Where("connector = ?", "gov").Count(&n).Error)
	require.Zero(t, n, "the refused first grant must not have committed")
	require.ErrorIs(t, read(), ErrConnectUnknownConnector, "the non-owner must still be denied after the refused create")

	_, err = w.c.CreateConnectRefGrant(w.ctx, w.f.adminID, borrowerRole, "gov", "prod/", nil)
	require.NoError(t, err)
	require.NoError(t, read(), "premise: the first grant opens delegation to the non-owning role holder")
}
