package sqlitepath_test

func init() {
	registerRawDirAllowance("internal/config/config.go:Load",
		"resolveConfigRelativePath anchors a relative storage.database.path at the config file's directory and returns the "+
			"same string (a file: URI or DSN suffix is kept as written, SQLITE-PATH-FAMILY-2); it derives no directory or file from it")
}
