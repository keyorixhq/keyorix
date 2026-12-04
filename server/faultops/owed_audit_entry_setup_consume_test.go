package faultops

// AUDIT-FAILCLOSED-ACCOUNTS-1 (#4718, ask 4718-setup-consume-split (a)): the
// password-setup consume revokes every PAT and session in its first commit through
// runOwedAuditMutation: never blocked by the audit log, its user.credentials_revoked
// row written or queued exactly once. Registered here, as its own file, instead of
// editing the two shared tables.
func init() {
	const setupConsumeOp = "REST POST /auth/setup/consume"
	owedAuditMoreOps = append(owedAuditMoreOps, setupConsumeOp)
	owedAuditExpectedOwedTypes[setupConsumeOp] = map[string]int{"user.credentials_revoked": 1}
}
