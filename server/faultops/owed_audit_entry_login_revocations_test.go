package faultops

// AUDIT-FAILCLOSED-LOGIN-1 (#4718): ending an impersonation is a revocation, so it
// commits through withOwedAuditMutation: never blocked by the audit log, its
// impersonation.end row written or queued exactly once. Registered here, as its own
// file, instead of editing the two shared tables.
func init() {
	const endImpersonationOp = "REST POST /api/v1/auth/end-impersonation"
	owedAuditMoreOps = append(owedAuditMoreOps, endImpersonationOp)
	owedAuditExpectedOwedTypes[endImpersonationOp] = map[string]int{"impersonation.end": 1}
}
