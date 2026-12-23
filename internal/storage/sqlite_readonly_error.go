package storage

import (
	"errors"
	"fmt"
	"path/filepath"

	msqlite "modernc.org/sqlite"
)

// sqliteReadOnly is SQLite's primary result code SQLITE_READONLY; its extended
// codes (1544 is SQLITE_READONLY_DIRECTORY) carry it in the low byte.
const sqliteReadOnly = 8

// ReadOnlyDatabaseError reports that the local SQLite database could not be
// opened for writing: its directory or file is read-only for the server user, or
// sits on a read-only mount. Restarting cannot change that, so the server exits
// 78 (operator action required) for it. Op is the boot step that hit it
// ("failed to connect to database" or "failed to migrate database").
type ReadOnlyDatabaseError struct {
	Op  string
	Dir string
	Err error
}

func (e *ReadOnlyDatabaseError) Error() string {
	return fmt.Sprintf("%s: %v: the SQLite data directory %s cannot be written by the server; "+
		"make it (and the database file in it) writable by the user that runs keyorix-server, or check for a read-only mount",
		e.Op, e.Err, e.Dir)
}

func (e *ReadOnlyDatabaseError) Unwrap() error { return e.Err }

// newReadOnlyDatabaseError returns a *ReadOnlyDatabaseError when err is SQLite's
// "attempt to write a readonly database" for the database at dbPath, else nil.
// op is the boot step prefix for the message.
func newReadOnlyDatabaseError(op, dbPath string, err error) error {
	se, ok := errors.AsType[*msqlite.Error](err)
	if !ok || se.Code()&0xff != sqliteReadOnly {
		return nil
	}
	path, isRealFile := localStorageDBFile(dbPath)
	if !isRealFile {
		return nil
	}
	return &ReadOnlyDatabaseError{Op: op, Dir: filepath.Dir(path), Err: err}
}
