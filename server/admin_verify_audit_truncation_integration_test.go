package main

// AUDIT-TRUNCATE-PROOF-NOV-1, process level: `keyorix-server admin verify-audit
// --checkpoint-key-file` against a database whose audit tail was cut with raw SQL.
// internal/auditverify/truncation_proof_test.go proves the verdicts through the
// real writer; this file pins what the BINARY exits with and prints for the cases
// where the attacker also deletes the newest checkpoint (case 2), every checkpoint
// row (case 3), or every signed trace (case 4: INDETERMINATE since FIX-AUDIT-VERIFY-1,
// BROKEN with an off-host --anchor). SQLite always; Postgres when KEYORIX_TEST_PG_DSN is set.
// The exit code and a message class are both asserted so a rewording cannot turn
// "detected" into exit 0.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

const (
	truncClassHighWater    = "truncated below the certified high-water mark"
	truncClassExternal     = "truncated below an externally-held anchor"
	truncClassAllStateGone = "looks exactly like a deployment that never wrote a checkpoint"
)

// truncDB abstracts the raw-SQL side of the fixture (the attacker's access).
type truncDB struct {
	t         *testing.T
	sqlDB     *sql.DB
	ph        func(i int) string // placeholder for argument i (1-based)
	dir       string
	env       []string
	bin       string
	verifyArg []string // the DB selector flags for verify-audit
	seed      func(n int) (chained int64, headID uint64, headHash string)
}

func (d *truncDB) exec(q string, args ...any) {
	d.t.Helper()
	if _, err := d.sqlDB.Exec(q, args...); err != nil {
		d.t.Fatalf("exec %q: %v", q, err)
	}
}

// signedCheckpoint inserts a correctly signed checkpoint row and moves the
// high-water mark to it (what the server's checkpoint write does).
func (d *truncDB) signedCheckpoint(key []byte, chained int64, headID uint64, headHash string) (sig string) {
	d.t.Helper()
	cp := &auditverify.Checkpoint{ChainedEvents: chained, HeadID: headID, HeadHash: headHash, KeyVersion: "v1"}
	sig = auditverify.SignCheckpoint(cp, key)
	d.exec(fmt.Sprintf(`INSERT INTO audit_checkpoints (chained_events, head_id, head_hash, key_version, signature, created_at)
		VALUES (%s,%s,%s,%s,%s,%s)`, d.ph(1), d.ph(2), d.ph(3), d.ph(4), d.ph(5), d.ph(6)),
		chained, headID, headHash, "v1", sig, time.Now().UTC())
	hw := strings.Join([]string{"v1", fmt.Sprintf("%d", chained), fmt.Sprintf("%d", headID), headHash, "v1", sig}, "\x1f")
	d.exec(fmt.Sprintf(`DELETE FROM system_metadata WHERE key = %s`, d.ph(1)), "audit_checkpoint_highwater")
	d.exec(fmt.Sprintf(`INSERT INTO system_metadata (key, value, updated_at) VALUES (%s,%s,%s)`, d.ph(1), d.ph(2), d.ph(3)),
		"audit_checkpoint_highwater", hw, time.Now().UTC())
	return sig
}

func (d *truncDB) verify(args ...string) (string, int) {
	d.t.Helper()
	return verifyAuditExitCode(d.t, d.bin, d.dir, d.env, append(append([]string(nil), d.verifyArg...), args...)...)
}

func newTruncDBs(t *testing.T) map[string]func(t *testing.T) *truncDB {
	t.Helper()
	return map[string]func(t *testing.T) *truncDB{
		"sqlite": func(t *testing.T) *truncDB {
			bin := buildServerBinary(t)
			dir, dbPath, env := setupVerifyAuditDB(t, bin)
			sqlDB, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatalf("open %s: %v", dbPath, err)
			}
			t.Cleanup(func() { _ = sqlDB.Close() })
			return &truncDB{t: t, sqlDB: sqlDB, ph: func(int) string { return "?" }, dir: dir, env: env, bin: bin,
				verifyArg: []string{"--config", "./keyorix.yaml"},
				seed:      func(n int) (int64, uint64, string) { return seedAuditChain(t, dbPath, n) }}
		},
		"postgres": func(t *testing.T) *truncDB {
			dsn := adminPgIsolatedDatabaseDSN(t, adminPgTestDSN(t))
			bin := buildServerBinary(t)
			dir, env := setupVerifyAuditPostgresDB(t, bin, dsn)
			sqlDB, err := sql.Open("pgx", dsn)
			if err != nil {
				t.Fatalf("open postgres: %v", err)
			}
			t.Cleanup(func() { _ = sqlDB.Close() })
			return &truncDB{t: t, sqlDB: sqlDB, ph: func(i int) string { return fmt.Sprintf("$%d", i) }, dir: dir, env: env, bin: bin,
				verifyArg: []string{"--pg-dsn", dsn},
				seed:      func(n int) (int64, uint64, string) { return seedAuditChainPG(t, dsn, n) }}
		},
	}
}

// twoCheckpoints seeds 10 events, signs a checkpoint, seeds 10 more, signs a
// second (so the newest and an older checkpoint both exist), and returns the key
// file plus the newest checkpoint's coordinates.
func (d *truncDB) twoCheckpoints() (keyFile string, key []byte, chained int64, headID uint64, headHash string) {
	d.t.Helper()
	key = make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c1, h1, hh1 := d.seed(10)
	d.signedCheckpoint(key, c1, h1, hh1)
	chained, headID, headHash = d.seed(10)
	d.signedCheckpoint(key, chained, headID, headHash)
	return writeKeyFile(d.t, d.dir, key), key, chained, headID, headHash
}

func forEachTruncDB(t *testing.T, fn func(t *testing.T, d *truncDB)) {
	t.Helper()
	for name, mk := range newTruncDBs(t) {
		t.Run(name, func(t *testing.T) { fn(t, mk(t)) })
	}
}

func requireExitAndClass(t *testing.T, out string, code, wantCode int, class string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("expected exit %d, got %d:\n%s", wantCode, code, out)
	}
	if !strings.Contains(out, class) {
		t.Errorf("expected the report to contain %q, got:\n%s", class, out)
	}
}

// Case 2: last 5 rows AND the newest checkpoint row deleted. The older checkpoint
// and the high-water mark still catch it: exit 1, truncation message.
func TestVerifyAudit_Truncation_Case2_NewestCheckpointAlsoDeleted_ExitOne(t *testing.T) {
	forEachTruncDB(t, func(t *testing.T, d *truncDB) {
		keyFile, _, _, headID, _ := d.twoCheckpoints()
		d.exec(fmt.Sprintf("DELETE FROM audit_events WHERE id > %s", d.ph(1)), headID-5)
		d.exec("DELETE FROM audit_checkpoints WHERE id = (SELECT MAX(id) FROM audit_checkpoints)")

		out, code := d.verify("--checkpoint-key-file", keyFile)
		requireExitAndClass(t, out, code, 1, truncClassHighWater)
		if !strings.Contains(out, "BROKEN") {
			t.Errorf("expected the verdict BROKEN, got:\n%s", out)
		}
	})
}

// Case 3: last 5 rows AND every checkpoint row deleted. The high-water mark in
// system_metadata still holds the certified length: exit 1.
func TestVerifyAudit_Truncation_Case3_AllCheckpointsAlsoDeleted_ExitOne(t *testing.T) {
	forEachTruncDB(t, func(t *testing.T, d *truncDB) {
		keyFile, _, _, headID, _ := d.twoCheckpoints()
		d.exec(fmt.Sprintf("DELETE FROM audit_events WHERE id > %s", d.ph(1)), headID-5)
		d.exec("DELETE FROM audit_checkpoints")

		out, code := d.verify("--checkpoint-key-file", keyFile)
		requireExitAndClass(t, out, code, 1, truncClassHighWater)
	})
}

// Case 4: rows, every checkpoint row AND the high-water mark deleted, on a chain
// whose writer left no verification-state row (this fixture is seeded by SQL, like
// a deployment that predates incremental verification). Nothing signed is left on
// the box: exit 2, INDETERMINATE (no_signed_trace; until FIX-AUDIT-VERIFY-1 this was
// exit 0, VALID), the reason points at --anchor-dir / --anchor and the report says it
// cannot rule truncation out. The off-host anchor exported before the cut turns the
// same database into exit 1.
func TestVerifyAudit_Truncation_Case4_AllSignedStateDeleted_Indeterminate_AnchorCatches(t *testing.T) {
	forEachTruncDB(t, func(t *testing.T, d *truncDB) {
		keyFile, key, chained, headID, headHash := d.twoCheckpoints()

		// `admin audit export-checkpoint`, as a file held outside the host.
		sig := auditverify.SignCheckpoint(&auditverify.Checkpoint{ChainedEvents: chained, HeadID: headID, HeadHash: headHash, KeyVersion: "v1"}, key)
		anchor, err := json.Marshal(map[string]any{
			"chained_events": chained, "head_id": headID, "head_hash": headHash, "key_version": "v1", "signature": sig,
		})
		if err != nil {
			t.Fatal(err)
		}
		anchorPath := filepath.Join(d.dir, "anchor.json")
		if err := os.WriteFile(anchorPath, anchor, 0o600); err != nil {
			t.Fatal(err)
		}

		d.exec(fmt.Sprintf("DELETE FROM audit_events WHERE id > %s", d.ph(1)), headID-5)
		d.exec("DELETE FROM audit_checkpoints")
		d.exec("DELETE FROM system_metadata WHERE key = 'audit_checkpoint_highwater'")

		out, code := d.verify("--checkpoint-key-file", keyFile)
		requireExitAndClass(t, out, code, 2, truncClassAllStateGone)
		for _, want := range []string{"Verdict: INDETERMINATE", "nothing signed in this database authenticates", "--anchor-dir"} {
			if !strings.Contains(out, want) {
				t.Errorf("expected the report to contain %q, got:\n%s", want, out)
			}
		}

		out, code = d.verify("--checkpoint-key-file", keyFile, "--anchor", anchorPath)
		requireExitAndClass(t, out, code, 1, truncClassExternal)
	})
}
