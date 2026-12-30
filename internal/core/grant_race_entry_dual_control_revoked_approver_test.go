package core

// RACE-DUALCONTROL-1 item 2: an approver loses the authority to approve after
// approving but before the threshold is reached. Two of three approvals are
// seeded; replica A's third approval races replica B revoking seeded approver
// 0 (removing their roles.assign role at the project, suspending them, or
// deleting them). The interesting interleaving pauses A after it counted the
// approvals and before its grant, and runs B's revocation whole in that
// window: the grant must not commit counting an approver whose revocation
// committed first. If B commits after A's grant, the grant stands.
func init() {
	for _, r := range []struct {
		name string
		kind dcKind
	}{
		{"role-removed", dcRevokeRole},
		{"suspended", dcSuspend},
		{"deleted", dcDelete},
	} {
		registerDualControlRace("dc-k3-approver-"+r.name, dualControlCase{
			required: 3, approvers: 3, seed: []int{0, 1},
			a: dcOp{kind: dcApprove, who: 2}, b: dcOp{kind: r.kind, who: 0},
		})
	}
}
