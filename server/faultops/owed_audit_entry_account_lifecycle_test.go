package faultops

// #5335: ops wired into the operation table by zz_account_lifecycle_ops_catalog_test.go
// that owe an audit row (ClaimPendingAuditEvent fires), registered as their own file instead
// of editing the shared tables (owed_audit_oracle_test.go, owed_audit_oracle_expected_types_test.go).
//
//   - self-share removal (withOwedAuditMutation, sharing.go): the removal owes share_self_removed.
func init() {
	for op, owed := range map[string]map[string]int{
		"REST DELETE /api/v1/secrets/{id}/self-share": {"share_self_removed": 1},
	} {
		owedAuditMoreOps = append(owedAuditMoreOps, op)
		owedAuditExpectedOwedTypes[op] = owed
	}
}
