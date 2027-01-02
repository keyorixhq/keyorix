package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/protectedmetrics"
	"github.com/keyorixhq/keyorix/internal/storage/sqliteintegrity"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// seedIntegrityFile writes a small SQLite file with a table and an index, the
// WAL folded into the file.
func seedIntegrityFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck
	for _, q := range []string{"PRAGMA journal_mode=WAL", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)", "CREATE INDEX t_v ON t(v)"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2000 {
		if _, err := db.Exec("INSERT INTO t(v) VALUES (?)", fmt.Sprintf("v-%05d-%s", i, strings.Repeat("x", 40))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	return path
}

func lastResult(t *testing.T, outcome string) float64 {
	t.Helper()
	n, err := testutil.GatherAndCount(protectedmetrics.Registry, "keyorix_sqlite_integrity_check_last_result")
	if err != nil || n == 0 {
		t.Fatalf("last_result not published: n=%d err=%v", n, err)
	}
	mfs, err := protectedmetrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "keyorix_sqlite_integrity_check_last_result" {
			continue
		}
		for _, m := range mf.GetMetric() {
			if m.GetLabel()[0].GetValue() == outcome {
				return m.GetGauge().GetValue()
			}
		}
	}
	t.Fatalf("no last_result series for outcome %q", outcome)
	return 0
}

type logCapture struct{ lines []string }

func (l *logCapture) logf(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}
func (l *logCapture) all() string { return strings.Join(l.lines, "\n") }

// A healthy file: success, "ok" logged, last_result{passed}=1, no ERROR.
func TestRunSQLiteIntegrityCheck_HealthyRaisesNoAlarm(t *testing.T) {
	path := seedIntegrityFile(t)
	var l logCapture
	got := runSQLiteIntegrityCheck(t.Context(), path, sqliteintegrity.Options{Pause: time.Millisecond}, l.logf)
	if got != middleware.SchedulerSuccess {
		t.Fatalf("outcome %s, want success\n%s", got, l.all())
	}
	if !strings.Contains(l.all(), "SQLite integrity check: ok, 2 table(s)") || strings.Contains(l.all(), "ERROR") {
		t.Fatalf("log:\n%s", l.all())
	}
	if lastResult(t, "passed") != 1 || lastResult(t, "damaged") != 0 {
		t.Fatal("last_result does not say passed")
	}
}

// One flipped bit in the index: failure, an ERROR line naming the table with
// SQLite's words and the advice, last_result{damaged}=1.
func TestRunSQLiteIntegrityCheck_DamageIsLoggedAndPublished(t *testing.T) {
	path := seedIntegrityFile(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var size, page int64
	if err := db.QueryRow("PRAGMA page_size").Scan(&size); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT pageno FROM dbstat WHERE name = 't_v' AND pagetype = 'leaf' ORDER BY pageno LIMIT 1").Scan(&page); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The last byte of an index leaf page is the rowid of its last entry.
	b := make([]byte, 1)
	at := page*size - 1
	if _, err := f.ReadAt(b, at); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0x01
	if _, err := f.WriteAt(b, at); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	var l logCapture
	got := runSQLiteIntegrityCheck(t.Context(), path, sqliteintegrity.Options{Pause: time.Millisecond}, l.logf)
	if got != middleware.SchedulerFailure {
		t.Fatalf("outcome %s, want failure\n%s", got, l.all())
	}
	for _, want := range []string{"ERROR: SQLite integrity check FAILED in table t:", "t_v", "The server keeps running.", "Restore from a backup", "Do not run VACUUM or REINDEX first"} {
		if !strings.Contains(l.all(), want) {
			t.Errorf("log lacks %q:\n%s", want, l.all())
		}
	}
	if lastResult(t, "damaged") != 1 || lastResult(t, "passed") != 0 {
		t.Fatal("last_result does not say damaged")
	}
}

// A check stopped by shutdown is skipped and not published as a result.
func TestRunSQLiteIntegrityCheck_ShutdownIsNotAResult(t *testing.T) {
	path := seedIntegrityFile(t)
	sqliteintegrity.RecordRun("passed", time.Unix(1, 0), time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	var l logCapture
	got := runSQLiteIntegrityCheck(ctx, path, sqliteintegrity.Options{Pause: time.Hour}, l.logf)
	if got != middleware.SchedulerSkipped || !strings.Contains(l.all(), "stopped by shutdown") {
		t.Fatalf("outcome %s\n%s", got, l.all())
	}
	if lastResult(t, "passed") != 1 {
		t.Fatal("a shutdown overwrote the last result")
	}
}

// The job starts only for a SQLite file, and not when the interval is 0.
func TestSQLiteIntegrityScheduler_OnlyForASQLiteFileAndNotWhenOff(t *testing.T) {
	for _, tc := range []struct {
		typ, path, interval string
		want                bool
	}{
		{"local", "/data/secrets.db", "", true},
		{"sqlite", "/data/secrets.db", "24h", true},
		{"local", "/data/secrets.db", "0", false},
		{"local", ":memory:", "", false},
		{"postgres", "", "", false},
		{"remote", "", "", false},
	} {
		cfg := &config.Config{}
		cfg.Storage.Type, cfg.Storage.Database.Path, cfg.Storage.Database.IntegrityCheckInterval = tc.typ, tc.path, tc.interval
		_, isFile := sqliteIntegrityTarget(cfg)
		iv, err := cfg.Storage.Database.EffectiveSQLiteIntegrityCheckInterval()
		if err != nil {
			t.Fatal(err)
		}
		if got := isFile && iv > 0; got != tc.want {
			t.Errorf("%+v: runs=%t, want %t", tc, got, tc.want)
		}
	}
}
