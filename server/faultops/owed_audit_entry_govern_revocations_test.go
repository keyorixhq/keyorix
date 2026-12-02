package faultops

// AUDIT-FAILCLOSED-GOVERN-2 (#4718): removing an OIDC binding revokes a workload's
// trust and disabling a dynamic-secret config is the kill switch, so both commit
// through withAuditedOrOwedMutation as revocations: never blocked by the audit log,
// their row written or queued exactly once. Registered here, as its own file,
// instead of editing the two shared tables.
func init() {
	const unbindOp = "REST DELETE /api/v1/projects/{id}/machine-identities/{machineId}/oidc-bindings/{bindingId}"
	const disableOp = "REST PATCH /api/v1/dynamic-secrets/configs/{id}/enabled"
	owedAuditMoreOps = append(owedAuditMoreOps, unbindOp, disableOp)
	owedAuditExpectedOwedTypes[unbindOp] = map[string]int{"machine_identity.oidc_unbound": 1}
	owedAuditExpectedOwedTypes[disableOp] = map[string]int{"dynamic_secret.config_disabled": 1}
}
