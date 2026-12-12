package faultops

// FIX-AUDIT-OUTAGE-NARROWING-1 (G18): a dynamic lease revoke drops the target
// credential first, so its dynamic_lease.revoked row is owed (ADR-112 Amendment 9,
// rules 2 and 9): the lease's revocation columns and a pending record of the row
// commit in one transaction. Before, #2406 failed the call when the row was refused
// and kept nothing to backfill it from; the effect-then-error exclusions that
// documented that (RevokeError written, error returned) are gone with it. The bulk
// ops revoke the catalog's one active lease. Registered here, as its own file,
// instead of editing the two shared tables.
func init() {
	for _, op := range []string{
		"REST POST /api/v1/dynamic-secrets/leases/{leaseID}/revoke",
		"REST POST /api/v1/dynamic-secrets/configs/{id}/revoke-all",
		"GRPC keyorix.v1.DynamicSecretService.RevokeLease",
		"GRPC keyorix.v1.DynamicSecretService.RevokeAllLeases",
	} {
		owedAuditMoreOps = append(owedAuditMoreOps, op)
		owedAuditExpectedOwedTypes[op] = map[string]int{"dynamic_lease.revoked": 1}
	}
}
