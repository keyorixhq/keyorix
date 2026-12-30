package core

// RACE-DUALCONTROL-1 item 1: the threshold-3 shapes at a 4-of-N request
// (grant_race_entry_dual_control_k3_test.go explains each), so an off-by-one
// that only bites above 3 (a count that treats the racer's own approval as
// already recorded, say) is caught too.
func init() {
	registerDualControlRace("dc-k4-straddle", dualControlCase{
		required: 4, approvers: 4, seed: []int{0, 1},
		a: dcOp{kind: dcApprove, who: 2}, b: dcOp{kind: dcApprove, who: 3},
	})
	registerDualControlRace("dc-k4-crossing", dualControlCase{
		required: 4, approvers: 5, seed: []int{0, 1, 2},
		a: dcOp{kind: dcApprove, who: 3}, b: dcOp{kind: dcApprove, who: 4},
	})
	registerDualControlRace("dc-k4-requester-vs-approver", dualControlCase{
		required: 4, approvers: 4, seed: []int{0, 1, 2},
		a: dcOp{kind: dcApprove, who: dcRequester}, b: dcOp{kind: dcApprove, who: 3},
	})
	registerDualControlRace("dc-k4-same-approver-twice", dualControlCase{
		required: 4, approvers: 4, seed: []int{0, 1},
		a: dcOp{kind: dcApprove, who: 2}, b: dcOp{kind: dcApprove, who: 2},
	})
}
