package faultops

// AUDIT-CONNECT-FAILCLOSED-1: a secret with no access schedule is readable at any
// time, so setting its FIRST schedule only narrows and commits through
// withAuditedOrOwedMutation as a revocation: never blocked by the audit log, its
// secret.schedule_set row written or queued exactly once. The catalog scenario sets
// the schedule of a fresh secret (no schedule yet); replacing one fails closed and is
// not listed. Registered here, as its own file, instead of editing the shared tables.
func init() {
	const setOp = "REST PUT /api/v1/secrets/{id}/schedule"
	owedAuditMoreOps = append(owedAuditMoreOps, setOp)
	owedAuditExpectedOwedTypes[setOp] = map[string]int{"secret.schedule_set": 1}
}
