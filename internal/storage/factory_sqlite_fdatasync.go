package storage

import (
	"errors"
	"log"
	"path/filepath"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/fdatasyncprobe"
	msqlite "modernc.org/sqlite"
)

// sqliteFdatasync is the seam over modernc.org/sqlite's process-wide switch, so
// tests can simulate a platform (macOS, Windows) where it is unavailable.
var sqliteFdatasync = msqlite.Fdatasync

// fdatasyncProbe is the seam over fdatasyncprobe.Probe, so tests can simulate
// a syscall filter that refuses fdatasync on any platform.
var fdatasyncProbe = fdatasyncprobe.Probe

// sqliteFdatasyncProbeDir is the directory applySQLiteFdatasync probes in: the
// database's own directory for a file database, "" (the system temporary
// directory) for an in-memory one. The probe tests the process's syscall
// filter, which is the same for every directory; next to the database is just
// the place the process is known to be able to write.
//
// The arguments are localStorageDBFile's result for the configured path, so
// the caller resolves a "file:" URI or DSN suffix before any directory is taken.
func sqliteFdatasyncProbeDir(path string, isRealFile bool) string {
	if isRealFile {
		return filepath.Dir(path)
	}
	return ""
}

// applySQLiteFdatasync honours database.fdatasync for the SQLite backend. It
// runs only on the SQLite paths (createLocalStorage, OpenGormDB), never for
// PostgreSQL, and never fails startup.
//
//   - Default (key absent) and true: before switching, one fdatasync(2) on a
//     probe file in probeDir. A syscall filter that permits fsync but not
//     fdatasync would otherwise turn every commit into a disk I/O error at
//     runtime; when the probe fails the process keeps fsync and logs one
//     warning. Where the driver cannot switch (macOS, Windows) it keeps fsync
//     and warns only if the operator set the key: the default is silent.
//   - Explicit false: switches the process back to fsync, so it wins over an
//     earlier switch made in the same process.
func applySQLiteFdatasync(db *config.DatabaseConfig, probeDir string) {
	explicit := db.FdatasyncExplicit()
	if !db.EffectiveFdatasync() {
		if _, err := sqliteFdatasync(false); err != nil && !errors.Is(err, msqlite.ErrFdatasyncUnavailable) {
			log.Printf("storage: database.fdatasync is false but SQLite could not be switched back to fsync (%v)", err)
		}
		return
	}
	if err := fdatasyncProbe(probeDir); err != nil {
		_, _ = sqliteFdatasync(false)
		log.Printf("storage: fdatasync(2) on a probe file failed (%v); SQLite keeps fsync. "+
			"A syscall filter (seccomp) that refuses fdatasync is the usual cause: allow fdatasync where fsync is allowed, "+
			"or set storage.database.fdatasync: false to keep fsync without this warning", err)
		return
	}
	if _, err := sqliteFdatasync(true); err != nil {
		if errors.Is(err, msqlite.ErrFdatasyncUnavailable) {
			if explicit {
				log.Printf("storage: database.fdatasync is set but this platform cannot sync with fdatasync; SQLite keeps fsync")
			}
			return
		}
		log.Printf("storage: database.fdatasync could not be enabled (%v); SQLite keeps its current sync call", err)
	}
}
