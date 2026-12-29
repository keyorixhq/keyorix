package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// refuseLegacyAnchoredFileURI fails Load when an absolute "file:" URI database
// path still has a database at the place earlier releases opened for it: the
// raw string up to any '?' joined to the config directory
// (<config dir>/file:/data/k.db). That file holds the deployment's data, and
// opening the URI's own file instead would start the server on an empty
// database without a word, leaving the old audit witness and any restore
// journal behind in the old directory. The operator moves the database or
// names the old path; nothing is moved automatically.
func refuseLegacyAnchoredFileURI(baseDir, dbPath, file string) error {
	base, _, _ := strings.Cut(dbPath, "?")
	legacy := filepath.Join(baseDir, base)
	_, err := os.Lstat(legacy)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("database.path %q: cannot check for a database that earlier releases kept at %s: %w", dbPath, legacy, err)
	}
	return fmt.Errorf("database.path %q names %s, but earlier releases read this setting as %s and a database exists there. "+
		"Stop the server and move that file (with its -wal, -shm and .audit-highwater-witness siblings) to %s, "+
		"or set storage.database.path to %q to keep using it (docs/UPGRADING.md, section \"SQLite storage.database.path written as an absolute file: URI\")",
		dbPath, file, legacy, file, legacy)
}
