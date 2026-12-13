package storage

// legacy_service_accounts_direct_test.go — #2541 stage 1, the step called
// directly (not through a snapshot upgrade), on SQLite and on PostgreSQL:
// idempotence, a missing table counting as empty, a seeded row keeping the
// marker out and logging the counts, and a marker recorded earlier when rows
// appear later.
//
// Rule chosen for the last case, and why: the marker is a statement about the
// database's state at its last migration, so it is re-evaluated on every boot
// and removed when rows are found. The step never returns an error for it (a
// boot must not newly fail on an existing install) and never deletes a row.
// Keeping a stale "empty" would let the stage-2 deletion be cleared against a
// database that now holds rows. See ADR-113 "The verified-empty gate".

import (
	"bytes"
	"database/sql"
	"log"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"
)

type legacySADirectEnv struct {
	gdb         *gorm.DB
	raw         *sql.DB
	placeholder string
}

func (e legacySADirectEnv) markerRows(t *testing.T) int64 {
	t.Helper()
	var n int64
	q := "SELECT COUNT(*) FROM system_metadata WHERE key = " + e.placeholder
	if err := e.raw.QueryRow(q, legacySAMarkerKeyLiteral).Scan(&n); err != nil {
		t.Fatalf("count marker rows: %v", err)
	}
	return n
}

func (e legacySADirectEnv) dropMarker(t *testing.T) {
	t.Helper()
	q := "DELETE FROM system_metadata WHERE key = " + e.placeholder
	if _, err := e.raw.Exec(q, legacySAMarkerKeyLiteral); err != nil {
		t.Fatalf("drop marker: %v", err)
	}
}

// step runs the production step and returns what it logged.
func (e legacySADirectEnv) step(t *testing.T, clientsExist, tokensExist bool) string {
	t.Helper()
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)
	if err := recordLegacyServiceAccountsState(e.gdb, clientsExist, tokensExist); err != nil {
		t.Fatalf("recordLegacyServiceAccountsState(%v, %v) returned an error: %v", clientsExist, tokensExist, err)
	}
	return logs.String()
}

func (e legacySADirectEnv) wantMarker(t *testing.T, want bool, ctx string) {
	t.Helper()
	s := readLegacySAState(t, e.raw, e.placeholder)
	if s.markerFound != want {
		t.Fatalf("%s: marker found = %v, want %v (%+v)", ctx, s.markerFound, want, s)
	}
	if want && s.marker != "empty" {
		t.Fatalf("%s: marker value = %q, want \"empty\"", ctx, s.marker)
	}
	if want && e.markerRows(t) != 1 {
		t.Fatalf("%s: %d marker rows, want exactly 1", ctx, e.markerRows(t))
	}
}

func runLegacySADirect(t *testing.T, e legacySADirectEnv) {
	t.Helper()
	e.wantMarker(t, true, "after migration")

	t.Run("empty tables, run twice: marker recorded once", func(t *testing.T) {
		e.dropMarker(t)
		if out := e.step(t, true, true); out != "" {
			t.Fatalf("empty tables logged: %s", out)
		}
		e.wantMarker(t, true, "first run")
		e.step(t, true, true)
		e.wantMarker(t, true, "second run")
	})

	t.Run("a table absent from the snapshot counts as empty", func(t *testing.T) {
		e.dropMarker(t)
		e.step(t, false, false)
		e.wantMarker(t, true, "both tables absent")
		e.dropMarker(t)
		e.step(t, true, false)
		e.wantMarker(t, true, "api_tokens absent")
		e.dropMarker(t)
		e.step(t, false, true)
		e.wantMarker(t, true, "api_clients absent")
	})

	t.Run("seeded row: no error, marker removed, counts logged, row kept", func(t *testing.T) {
		e.step(t, true, true)
		e.wantMarker(t, true, "marker recorded earlier")
		if _, err := e.raw.Exec("INSERT INTO api_clients (name, client_id, client_secret) VALUES ('legacy', 'legacy-client', 'sentinel-secret-hash')"); err != nil {
			t.Fatalf("seed api_clients: %v", err)
		}
		out := e.step(t, true, true)
		e.wantMarker(t, false, "rows appeared after the marker was recorded")
		if !strings.Contains(out, "WARNING: legacy service-account tables are not empty (api_clients: 1 rows, api_tokens: 0 rows)") {
			t.Fatalf("warning with counts missing; log was:\n%s", out)
		}
		for _, leak := range []string{"sentinel-secret-hash", "legacy-client"} {
			if strings.Contains(out, leak) {
				t.Fatalf("log leaks row content %q:\n%s", leak, out)
			}
		}
		var n int64
		if err := e.raw.QueryRow("SELECT COUNT(*) FROM api_clients").Scan(&n); err != nil || n != 1 {
			t.Fatalf("api_clients rows = %d (err %v), want the 1 seeded row kept", n, err)
		}

		out = e.step(t, true, true)
		e.wantMarker(t, false, "second run with the row still present")
		if !strings.Contains(out, "api_clients: 1 rows") {
			t.Fatalf("second run did not warn again; log was:\n%s", out)
		}

		if _, err := e.raw.Exec("DELETE FROM api_clients"); err != nil {
			t.Fatal(err)
		}
		e.step(t, true, true)
		e.wantMarker(t, true, "after the row was deleted")
	})
}

func TestLegacyServiceAccountsState_DirectSQLite(t *testing.T) {
	gdb, raw := migrateSQLiteFile(t, filepath.Join(t.TempDir(), "keyorix.db"))
	runLegacySADirect(t, legacySADirectEnv{gdb: gdb, raw: raw, placeholder: "?"})
}

// TestLegacyServiceAccountsState_DirectPostgres is the same scenario on
// PostgreSQL. Skips without KEYORIX_TEST_PG_DSN.
func TestLegacyServiceAccountsState_DirectPostgres(t *testing.T) {
	base := pgTestDSN(t)
	_, dsn := pgCreateDatabase(t, base)
	gdb := pgOpenGorm(t, dsn)
	if err := MigrateExisting(gdb); err != nil {
		t.Fatalf("migrate: %v", redactDSN(err))
	}
	raw := pgOpenRaw(t, dsn)
	defer func() { _ = raw.Close() }()
	runLegacySADirect(t, legacySADirectEnv{gdb: gdb, raw: raw, placeholder: "$1"})
}
