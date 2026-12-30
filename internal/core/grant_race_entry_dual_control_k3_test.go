package core

// RACE-DUALCONTROL-1 item 1: a 3-of-N access request raced by two replicas.
//
//   - straddle: one approval seeded, two more race. Each racer's count sees one
//     prior approval, so each alone is still below the threshold; only the
//     per-request lock (dualControlLockKey) makes the second count see the
//     first's row and grant. Without it both record partial approvals and the
//     request is stranded at three distinct approvers and no grant.
//   - crossing: two approvals seeded, two distinct approvers race, each
//     crossing the threshold on its own count. Exactly one may grant; the
//     request must end with exactly three approval rows.
//   - requester: two seeded, the requester races a real third approver. The
//     requester is refused and never recorded; the third approver grants.
//   - same approver twice (below and at the threshold): one approver's two
//     concurrent approvals count once.
func init() {
	registerDualControlRace("dc-k3-straddle", dualControlCase{
		required: 3, approvers: 3, seed: []int{0},
		a: dcOp{kind: dcApprove, who: 1}, b: dcOp{kind: dcApprove, who: 2},
	})
	registerDualControlRace("dc-k3-crossing", dualControlCase{
		required: 3, approvers: 4, seed: []int{0, 1},
		a: dcOp{kind: dcApprove, who: 2}, b: dcOp{kind: dcApprove, who: 3},
	})
	registerDualControlRace("dc-k3-requester-vs-approver", dualControlCase{
		required: 3, approvers: 3, seed: []int{0, 1},
		a: dcOp{kind: dcApprove, who: dcRequester}, b: dcOp{kind: dcApprove, who: 2},
	})
	registerDualControlRace("dc-k3-same-approver-twice", dualControlCase{
		required: 3, approvers: 3, seed: []int{0},
		a: dcOp{kind: dcApprove, who: 1}, b: dcOp{kind: dcApprove, who: 1},
	})
	registerDualControlRace("dc-k3-same-approver-twice-at-threshold", dualControlCase{
		required: 3, approvers: 3, seed: []int{0, 1},
		a: dcOp{kind: dcApprove, who: 2}, b: dcOp{kind: dcApprove, who: 2},
	})
}
