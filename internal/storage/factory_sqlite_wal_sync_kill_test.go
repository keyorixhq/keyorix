//go:build !windows

package storage

// factory_sqlite_wal_sync_kill_test.go — a Keyorix process killed with
// SIGKILL at SQLite audit_durability standard, with the -wal sync task
// running, loses no acknowledged audit row and leaves a chain that verifies
// (ADR-112 Amendment 7's process-crash row, kept with Amendment 8's task). The
// child process is this test binary re-executed, the shape of
// internal/encryption's process_crash_recovery_redproof_test.go: it writes,
// records each acknowledged row, and kills itself mid-run with rows still
// pending a sync. What a kill cannot show is a power cut: the kernel keeps
// the page cache. That is factory_sqlite_wal_sync_crash_test.go's model.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const (
	walKillHelperEnv   = "KEYORIX_TEST_WAL_KILL_HELPER_DB"
	walKillHelperReads = 40
)

// TestSQLiteWALSyncKillHelperProcess is the child: it is skipped unless the
// parent set walKillHelperEnv.
func TestSQLiteWALSyncKillHelperProcess(t *testing.T) {
	dbPath := os.Getenv(walKillHelperEnv)
	if dbPath == "" {
		t.Skip("helper process for TestSQLiteWALSync_KillMinus9LosesNothingAcknowledged")
	}
	if err := i18n.InitializeForTesting(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cfg := &config.Config{}
	cfg.Storage.Type = "sqlite"
	cfg.Storage.Database.Path = dbPath
	cfg.Storage.Database.AuditDurability = "standard"
	cfg.Storage.Database.AuditSyncInterval = "50ms"
	st, err := NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	ls := st.(*store.LocalStorage)
	acks, err := os.OpenFile(dbPath+".acks", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- test temp file
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	ctx := context.Background()
	for i := range walKillHelperReads {
		eventType := "secret.read"
		if i%10 == 0 {
			eventType = "secret.updated" // a FULL batch now and then
		}
		ev := readAuditEvent(eventType, true, i)
		if err := ls.LogAuditEvent(ctx, ev); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		// The row is acknowledged once LogAuditEvent returned: record it.
		if _, err := fmt.Fprintln(acks, ev.Description); err != nil {
			os.Exit(2)
		}
	}
	// Die with the last read audits committed on NORMAL and, very likely,
	// not yet synced: no Close, no final sync.
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGKILL)
	select {}
}

func TestSQLiteWALSync_KillMinus9LosesNothingAcknowledged(t *testing.T) {
	if os.Getenv(walKillHelperEnv) != "" {
		t.Skip("running as the helper process")
	}
	dbPath := filepath.Join(t.TempDir(), "kill.db")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSQLiteWALSyncKillHelperProcess$", "-test.count=1") // #nosec G204 -- re-executes this test binary
	cmd.Env = append(os.Environ(), walKillHelperEnv+"="+dbPath)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	require.ErrorAs(t, err, &ee, "the helper must die by signal; output:\n%s", out)
	ws, ok := ee.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	require.True(t, ws.Signaled() && ws.Signal() == syscall.SIGKILL, "helper exit: %v; output:\n%s", err, out)

	raw, err := os.ReadFile(dbPath + ".acks") // #nosec G304 -- test temp file
	require.NoError(t, err)
	acked := strings.Fields(strings.ReplaceAll(string(raw), " #", "#"))
	require.Len(t, acked, walKillHelperReads, "every write was acknowledged before the kill")

	ls := reopenKilledStore(t, dbPath)
	res, err := ls.VerifyAuditChain(context.Background(), nil)
	require.NoError(t, err)
	require.True(t, res.Valid, "the chain must verify after the kill: %+v", res)
	var rows []models.AuditEvent
	require.NoError(t, ls.DB().Order("id ASC").Find(&rows).Error)
	got := make([]string, 0, len(rows))
	for _, r := range rows {
		got = append(got, strings.ReplaceAll(r.Description, " #", "#"))
	}
	require.Equal(t, acked, got, "a process kill loses no acknowledged audit row, in commit order")
}

// reopenKilledStore opens the killed child's database through the factory at
// standard, as a restarted server would.
func reopenKilledStore(t *testing.T, dbPath string) *store.LocalStorage {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	cfg := &config.Config{}
	cfg.Storage.Type = "sqlite"
	cfg.Storage.Database.Path = dbPath
	cfg.Storage.Database.AuditDurability = "standard"
	st, err := NewStorageFactory().CreateStorage(cfg)
	require.NoError(t, err)
	ls := st.(*store.LocalStorage)
	t.Cleanup(func() { _ = ls.Close() })
	return ls
}
