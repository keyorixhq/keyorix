// sqlite_integrity_realbinary_test.go -- DB-INTEGRITY-1 item 2, against the
// real binary: the table-by-table check the server runs passes on the live
// database of a running, bootstrapped server, finds one flipped bit in a table
// the secret path does not use, and while it does the server keeps answering:
// a secret stored before the damage is still read back, and a new one written.
package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/sqliteintegrity"
)

func TestSQLiteIntegrityCheck_RealBinary_DamageFoundAndSecretsStillServed(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns real server processes")
	}
	e := newEdgeInstall(t, buildServerBinary(t), true)
	p := e.start("", "KEYORIX_BOOTSTRAP_TOKEN="+edgeBootTok)
	e.waitHealthy(p)
	a := e.api()
	a.bootstrap(t)
	a.login(t)
	projectID := a.id(t, "/api/v1/projects", map[string]string{"name": "integrity-project"})
	envID := a.id(t, fmt.Sprintf("/api/v1/projects/%d/environments", projectID), map[string]string{"name": "integrity-env"})
	kept := a.id(t, "/api/v1/secrets", map[string]any{"name": "kept", "value": "still-here", "project_id": projectID, "environment_id": envID, "type": "generic"})

	cfg, err := config.Load(filepath.Join(e.dir, "keyorix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dbPath := cfg.Storage.Database.Path
	if !filepath.IsAbs(dbPath) {
		dbPath = filepath.Join(e.dir, dbPath)
	}
	fast := sqliteintegrity.Options{Pause: 1}
	rep, err := sqliteintegrity.CheckTableByTable(t.Context(), dbPath, fast)
	if err != nil || rep.Outcome != sqliteintegrity.Passed {
		t.Fatalf("healthy live database: %+v, %v", rep, err)
	}
	e.kill9(p)

	// tags: rows the secret read and write paths never touch, spread over
	// several pages; then one flipped bit in its first leaf page.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3000 {
		if _, err := db.Exec("INSERT INTO tags(name) VALUES (?)", fmt.Sprintf("tag-%05d-%s", i, strings.Repeat("t", 40))); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	damageFirstLeafOf(t, dbPath, "tags")

	p = e.start("")
	e.waitHealthy(p)
	a = e.api()
	a.login(t)
	rep, err = sqliteintegrity.CheckTableByTable(t.Context(), dbPath, fast)
	if err != nil || rep.Outcome != sqliteintegrity.Damaged || rep.Table != "tags" {
		t.Fatalf("damaged live database: want damaged in tags, got %+v, %v", rep, err)
	}
	var d struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(a.must(t, http.MethodGet, fmt.Sprintf("/api/v1/secrets/%d?include_value=true", kept), nil, http.StatusOK), &d); err != nil || d.Value != "still-here" {
		t.Fatalf("a secret stored before the damage is not served after the check found it: %q, %v", d.Value, err)
	}
	a.id(t, "/api/v1/secrets", map[string]any{"name": "after-damage", "value": "v", "project_id": projectID, "environment_id": envID, "type": "generic"})
	e.kill9(p)
}
