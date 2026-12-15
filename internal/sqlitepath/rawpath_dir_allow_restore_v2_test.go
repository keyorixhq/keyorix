package sqlitepath_test

func init() {
	registerRawDirAllowance("server/admin/restore.go:runAdminRestoreV2",
		"runAdminRestoreV2 is entered only after resolveRestoreSQLitePath rewrote cfg.Storage.Database.Path to the file the "+
			"server opens (restore.go, the caller before this function), so the value it reads is already a plain file path")
}
