package auditverify

// NULL-column contract shared by the hostile-file oracle (sqlite_file_fuzz_test.go)
// and the verifier: see TestHostileFileOracle_NullColumns.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// buildNullLegacyPrefixDB returns a chained database of n events preceded by two
// legacy rows that are NULL in every nullable column, entry_hash included.
func buildNullLegacyPrefixDB(tb testing.TB, n int) []byte {
	tb.Helper()
	return buildSmallAuditDB(tb, n, func(db *sql.DB) {
		for _, stmt := range []string{
			`UPDATE audit_events SET id = id + 1000`, // two steps: a +2 shift collides row by row
			`UPDATE audit_events SET id = id - 998`,
		} {
			if _, err := db.Exec(stmt); err != nil {
				tb.Fatal(err)
			}
		}
		// NULL in every column but event_time: a NULL event_time is a run error
		// (no verdict) in the verifier's earliest-time query, not a legacy row.
		legacy := time.Date(2025, 12, 31, 0, 0, 0, 0, time.UTC)
		for id := 1; id <= 2; id++ {
			if _, err := db.Exec(`INSERT INTO audit_events (id, event_time) VALUES (?, ?)`, id, legacy); err != nil {
				tb.Fatal(err)
			}
		}
	})
}

// TestHostileFileOracle_NullColumns pins the NULL contract the oracle shares with
// the verifier: NULLs before the chain starts are legacy rows and the oracle must
// read them instead of failing its own scan; a NULL inside the chained region is
// named, never confirmed as VALID.
func TestHostileFileOracle_NullColumns(t *testing.T) {
	var lastReason string
	run := func(b []byte) (Verdict, bool, string, error) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.db")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := OpenSQLiteReadOnly(path)
		if err != nil {
			t.Fatal(err)
		}
		res, err := Verify(context.Background(), db, Options{})
		_ = db.Close()
		why, werr := independentChainBroken(path)
		if err == nil {
			lastReason = res.Reason
		}
		if err != nil { // a run error is no verdict, as in the fuzz target
			return VerdictBroken, false, why, werr
		}
		return res.Verdict, true, why, werr
	}

	// Legacy NULL rows ahead of an intact chain: both sides say VALID.
	verdict, _, why, err := run(buildNullLegacyPrefixDB(t, 4))
	if verdict != VerdictValid {
		t.Fatalf("verifier: %v, want VALID for NULL legacy rows before the chain (reason: %s)", verdict, lastReason)
	}
	if err != nil || why != "" {
		t.Fatalf("independent walk on NULL legacy rows: why=%q err=%v, want a clean walk", why, err)
	}

	// A NULL inside the chained region is never VALID, and the walk names it.
	for name, mut := range map[string]string{
		"NULL entry_hash":    `UPDATE audit_events SET entry_hash=NULL WHERE id=4`,
		"NULL description":   `UPDATE audit_events SET description=NULL WHERE id=4`,
		"NULL event_time":    `UPDATE audit_events SET event_time=NULL WHERE id=4`,
		"NULL impersonation": `UPDATE audit_events SET impersonation=NULL WHERE id=4`,
	} {
		verdict, _, why, err := run(buildSmallAuditDB(t, 6, func(db *sql.DB) { _, _ = db.Exec(mut) }))
		if verdict == VerdictValid {
			t.Errorf("%s: verifier answered VALID", name)
		}
		if err != nil || why == "" {
			t.Errorf("%s: independent walk why=%q err=%v, want a named break", name, why, err)
		}
	}
}
