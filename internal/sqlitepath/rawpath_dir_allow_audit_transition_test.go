package sqlitepath_test

func init() {
	registerRawDirAllowance("internal/encryptionops/audit_transition.go:openAuditKeyChange",
		"openAuditKeyChange hands cfg.Storage.Database.Path to sqliteWitnessPath, which resolves it with sqlitepath.DatabaseFile "+
			"before auditverify.WitnessPath derives the witness file (audit_transition.go, sqliteWitnessPath), so the derived "+
			"file sits beside the database the server opens, as wire_audit.go does")
}
