package admin

import (
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

// witnessPathForDatabase is the audit high-water witness file beside the
// SQLite database the server opens for storage.database.path ("./secrets.db"
// when empty). The directory comes from the file the server's own resolver
// names, so a "file:" URI or a DSN suffix puts the witness beside the real
// database instead of in a directory derived from the raw string.
func witnessPathForDatabase(dbPath string) string {
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	if file, isRealFile := sqlitepath.DatabaseFile(dbPath); isRealFile {
		dbPath = file
	}
	return auditverify.WitnessPath(dbPath)
}
