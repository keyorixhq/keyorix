package faultops

// AUDIT-OUTAGE-LEGALHOLD-1 (ask audit-outage-policy-1-legal-hold-place (a)): placing
// a legal hold only stops purges, and the audit-log purge commits without its own
// row, so a hold must be placeable while the audit log is down. It commits through
// withOwedAuditMutation: never blocked by the audit log, its row written or queued
// exactly once. Lifting stays fail closed (auditTx3FailClosedOps). Registered here,
// as its own file, instead of editing the two shared tables.
func init() {
	const placeOp = "REST POST /api/v1/legal-hold"
	owedAuditMoreOps = append(owedAuditMoreOps, placeOp)
	owedAuditExpectedOwedTypes[placeOp] = map[string]int{"data.legal_hold_placed": 1}
}
