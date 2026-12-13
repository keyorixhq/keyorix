package faultops

// #5335: ops wired into the operation table by zz_account_lifecycle_ops_catalog_test.go
// that owe an audit row (ClaimPendingAuditEvent fires), registered as their own file instead
// of editing the shared tables (owed_audit_oracle_test.go, owed_audit_oracle_expected_types_test.go).
//
//   - self-share removal (withOwedAuditMutation, sharing.go): the removal owes share_self_removed.
//   - ReissueOneTimePassword (REST, gRPC): commit 1, the narrowing, owes the
//     restricted-account row; commit 2 (the new credential) is fail closed, not owed.
func init() {
	for op, owed := range map[string]map[string]int{
		"REST DELETE /api/v1/secrets/{id}/self-share":            {"share_self_removed": 1},
		"REST POST /api/v1/users/{id}/reissue-one-time-password": {"user.one_time_password_reissue_restricted": 1},
		"GRPC keyorix.v1.UserService.ReissueOneTimePassword":     {"user.one_time_password_reissue_restricted": 1},
	} {
		owedAuditMoreOps = append(owedAuditMoreOps, op)
		owedAuditExpectedOwedTypes[op] = owed
	}
}

// The audit checkpoint writes a signed AuditCheckpoint row over the chain, not an
// AuditEvent: it changes no access, permission or credential, and the checkpoint row is
// itself the tamper-evidence record. It does NOT record who requested it, which is the
// reason this is listed here as a reviewed baseline and not as "safe"
// (FuzzAuditCompleteness oracle 1; TestKnownUnauditedOperationsAreStillUnaudited keeps it honest).
func init() {
	knownUnauditedOperations["REST POST /api/v1/audit/checkpoint"] = true
	knownUnauditedOperations["GRPC keyorix.v1.AuditService.WriteAuditCheckpoint"] = true
}
