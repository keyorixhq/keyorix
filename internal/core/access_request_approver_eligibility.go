package core

import (
	"context"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// RACE-DUALCONTROL-1: an M-of-K approval counts approvers who STILL may approve.
//
// An approval row records that its approver had the authority to approve when
// they signed off. Nothing removes the row when that authority goes away: a
// role removal, a suspension or a deletion leaves it in place. Counting rows
// alone therefore let a request reach its threshold on the sign-off of someone
// who could no longer approve it — revoke one of two approvers of a 3-of-N
// request, and a single further approval granted the role. The threshold is a
// statement about the people who agree NOW, so each counted approver is judged
// again, from fresh rows, by the same tests an approval itself must pass:
//
//   - the account is active and not login-blocked (requireActorActive), or for
//     a machine approver its identity is active;
//   - it holds roles.assign at the request's scope, and every permission of
//     the role being granted (requireGranterHoldsRolePermissions).
//
// countEligibleApprovalsOn runs before the threshold decision (the count), and
// again inside the grant's transaction as its last read before the request is
// marked approved (requireApprovalThresholdStillMetOn), so a revocation that
// commits while the approval is between its count and its grant is seen and
// the grant rolls back. A revocation that commits after that read serializes
// after the grant: the approvers were all eligible when it was decided.

// approverStillEligibleOn reports whether approval's approver may still count
// toward a request for a role bundling perms at scope, reading through st.
// A positive not-found (the approver was deleted) is "not eligible"; a read
// fault is returned so the caller fails closed with a retry answer.
func approverStillEligibleOn(ctx context.Context, st storage.Storage, approval *models.AccessRequestApproval, perms []*models.Permission, scope Scope) (bool, error) {
	machineID := approval.ApproverMachineIdentityID
	if machineID != 0 {
		m, err := st.GetMachineIdentity(ctx, machineID)
		if err != nil {
			if isPositiveNotFound(err) {
				return false, nil
			}
			return false, err
		}
		if m == nil || m.State != MachineActive {
			return false, nil
		}
	} else {
		u, err := st.GetUser(ctx, approval.ApproverID)
		if err != nil {
			if isPositiveNotFound(err) {
				return false, nil
			}
			return false, err
		}
		if u == nil || !u.IsActive || AccountLoginBlocked(u.ID, u.AccountState) {
			return false, nil
		}
	}
	names := make([]string, 0, len(perms)+1)
	names = append(names, "roles.assign")
	for _, p := range perms {
		names = append(names, p.Name)
	}
	for _, name := range names {
		var r *storage.PrincipalPermission
		var err error
		if machineID != 0 {
			r, err = st.ResolveMachinePermissionAt(ctx, machineID, scope, name)
		} else {
			r, err = st.ResolveUserPermissionAt(ctx, approval.ApproverID, scope, name)
		}
		if err != nil {
			return false, err
		}
		// Same reading as userHasScopedPermission: no role at scope is a no; a
		// bypass role is a yes for every permission.
		if r == nil || len(r.RoleIDs) == 0 {
			return false, nil
		}
		if !r.BypassesPermissionChecks && !r.HasPermission {
			return false, nil
		}
	}
	return true, nil
}

// countEligibleApprovalsOn returns how many of approvals still count toward a
// request for roleID at scope (approverStillEligibleOn), reading through st.
func countEligibleApprovalsOn(ctx context.Context, st storage.Storage, approvals []*models.AccessRequestApproval, roleID uint, scope Scope) (int, error) {
	if len(approvals) == 0 {
		return 0, nil
	}
	perms, err := st.GetRolePermissions(ctx, roleID)
	if err != nil {
		return 0, fmt.Errorf("failed to resolve role permissions: %w", &storageReadFault{cause: err})
	}
	n := 0
	for _, a := range approvals {
		ok, err := approverStillEligibleOn(ctx, st, a, perms, scope)
		if err != nil {
			return 0, fmt.Errorf("failed to re-check approver authority: %w", &storageReadFault{cause: err})
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// requireApprovalThresholdStillMetOn is the grant transaction's re-check: it
// re-lists requestID's approvals through tx and refuses unless the finalizing
// approver plus the OTHER approvers still eligible reach required. The
// finalizing approver is counted as one, the same way the count before the
// grant counts them: this very call just judged them (requireActorActive,
// requireGranterHoldsRolePermissions). The refusal rolls the grant back;
// nothing is granted.
func requireApprovalThresholdStillMetOn(ctx context.Context, tx storage.Storage, requestID, roleID uint, scope Scope, required int, approverID, approverMachineID uint) error {
	approvals, err := tx.ListAccessRequestApprovals(ctx, requestID)
	if err != nil {
		return fmt.Errorf("failed to read approvals: %w", &storageReadFault{cause: err})
	}
	others := make([]*models.AccessRequestApproval, 0, len(approvals))
	for _, a := range approvals {
		if a.ApproverID != approverID || a.ApproverMachineIdentityID != approverMachineID {
			others = append(others, a)
		}
	}
	eligible, err := countEligibleApprovalsOn(ctx, tx, others, roleID, scope)
	if err != nil {
		return err
	}
	eligible++
	if eligible < required {
		return fmt.Errorf("access request has %d of %d approvals from approvers who may still approve it "+
			"(an approver's access was revoked); no role was granted: %w", eligible, required, ErrPermissionDenied)
	}
	return nil
}
