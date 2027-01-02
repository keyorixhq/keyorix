// validate_integrity_realbinary_test.go -- DB-INTEGRITY-1 item 1, driven like
// an operator: the real binary's `admin validate --integrity-only` passes next
// to a running, bootstrapped server without taking the admin lock, and after
// the server has stopped, one flipped bit in a page of the live database makes
// `admin validate` exit 1 with SQLite's lines and the advice.
package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

func TestAdminValidateIntegrity_RealBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns real server processes")
	}
	e := newEdgeInstall(t, buildServerBinary(t), true)
	p := e.start("", "KEYORIX_BOOTSTRAP_TOKEN="+edgeBootTok)
	e.waitHealthy(p)
	e.api().bootstrap(t)

	out, err := runAdmin(t, e.bin, e.dir, e.env, "validate", "--integrity-only", "--config", "./keyorix.yaml")
	if err != nil || !strings.Contains(out, "Database integrity (SQLite PRAGMA integrity_check): OK") {
		t.Fatalf("validate --integrity-only next to a running server: err=%v\n%s", err, out)
	}
	if out, err := runAdmin(t, e.bin, e.dir, e.env, "validate", "--config", "./keyorix.yaml"); err == nil {
		t.Fatalf("premise: plain validate refuses while the server holds the database\n%s", out)
	}
	e.kill9(p)

	cfg, err := config.Load(filepath.Join(e.dir, "keyorix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dbPath := cfg.Storage.Database.Path
	if !filepath.IsAbs(dbPath) {
		dbPath = filepath.Join(e.dir, dbPath)
	}
	damageFirstLeafOf(t, dbPath, "audit_events")

	out, err = runAdmin(t, e.bin, e.dir, e.env, "validate", "--config", "./keyorix.yaml")
	if err == nil {
		t.Fatalf("validate passed a damaged database:\n%s", out)
	}
	for _, want := range []string{"Database integrity (SQLite PRAGMA integrity_check): FAILED", "Restore from a backup", "Do not run VACUUM or REINDEX first"} {
		if !strings.Contains(out, want) {
			t.Errorf("validate output lacks %q:\n%s", want, out)
		}
	}
}

// damageFirstLeafOf folds the WAL into the file, then flips the top bit of
// the first cell pointer of table's first leaf page.
func damageFirstLeafOf(t *testing.T, path, table string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var size, page int64
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("PRAGMA page_size").Scan(&size); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT pageno FROM dbstat WHERE name = ? AND pagetype = 'leaf' ORDER BY pageno LIMIT 1", table).Scan(&page); err != nil {
		t.Fatalf("premise: %s has a leaf page: %v", table, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	b := make([]byte, 1)
	at := (page-1)*size + 8
	if _, err := f.ReadAt(b, at); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0x80
	if _, err := f.WriteAt(b, at); err != nil {
		t.Fatal(err)
	}
}
