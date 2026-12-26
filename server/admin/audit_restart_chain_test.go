package admin

// `admin audit restart-chain` (audit_restart_chain.go, ADR-134 §4.2-4.3,
// AUDIT-RESTART-CMD-1) driven the way the command drives the planner, against
// a real SQLite store: it plans and prints the plan digest, writing nothing
// without --confirm (the writes: audit_restart_chain_confirm_test.go).

import (
	"context"
	"fmt"
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

const restartChainTestDep = "dep-restart"

func resetRestartChainFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		restartChainExpectFirst, restartChainOperator, restartChainApprover, restartChainReason = 0, "", "", ""
		restartChainEvidence, restartChainRecoveryKey, restartChainPlanDigest, restartChainResumeSeal = "", "", "", ""
		restartChainNoAnchorAck, restartChainConfirm = false, false
		restartChainPassphrase.Stdin, restartChainPassphrase.FDSet, restartChainPassphrase.FD = false, false, 0
	}
	reset()
	t.Cleanup(reset)
}

func restartChainSetFlags(expect uint64) {
	restartChainExpectFirst = expect
	restartChainOperator, restartChainApprover = "ops-oncall", "sec-officer"
	restartChainReason = "INC-78: row 5 rewritten, no original"
	restartChainEvidence = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	restartChainRecoveryKey = "-"
	restartChainNoAnchorAck = true
}

// restartChainEnv is a SQLite trail bound to restartChainTestDep: 3 events,
// the binding marker (#4) and 5 more (#5..#9).
type restartChainEnv struct {
	dbPath      string
	db          *gorm.DB
	anchorDir   string
	recoveryGen int
}

func newRestartChainEnv(t *testing.T) *restartChainEnv {
	t.Helper()
	resetRestartChainFlags(t)
	e := &restartChainEnv{dbPath: filepath.Join(t.TempDir(), "secrets.db"), recoveryGen: 1}
	db, err := gorm.Open(sqlite.Open(e.dbPath), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	e.db = db
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}, &models.RecoveryKeyRecord{}))
	st := storelib.NewLocalStorage(db)
	ok := true
	log := func(typ, desc string) {
		require.NoError(t, st.LogAuditEvent(context.Background(), &models.AuditEvent{EventType: typ, Description: desc, Success: &ok,
			ActorType: "user", EventTime: time.Now().UTC().Truncate(time.Second)}))
	}
	for i := range 3 {
		log("secret.read", fmt.Sprintf("event %d", i))
	}
	log("system.audit_deployment_bound", "audit trail bound to this deployment (deployment "+restartChainTestDep+")")
	for i := range 5 {
		log("secret.read", fmt.Sprintf("event %d", i+3))
	}
	require.NoError(t, db.Save(&models.SystemMetadata{Key: auditverify.DeploymentIDKey, Value: restartChainTestDep}).Error)
	return e
}

func (e *restartChainEnv) forge(t *testing.T, id int) {
	t.Helper()
	require.NoError(t, e.db.Exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged", id).Error)
}

// run is runRestartChain after the lock, the key derivation and the recovery
// key check.
func (e *restartChainEnv) run(t *testing.T) (string, error) {
	t.Helper()
	id, err := restartChainFlags()
	if err != nil {
		return "", err
	}
	id.RecoveryKeyGeneration = e.recoveryGen
	db, err := auditverify.OpenSQLiteReadOnlyInPlace(e.dbPath)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	return captureStdout(t, func() error {
		return restartChain(context.Background(), db, acceptLossTestKey, e.target(), id)
	})
}

// target is the env's store, keyed "v1", witnessed at the database's witness
// path, without anchor publication.
func (e *restartChainEnv) target() restartChainTarget {
	return restartChainTarget{st: storelib.NewLocalStorage(e.db), kid: "v1", witness: witnessPathForDatabase(e.dbPath), anchorDir: e.anchorDir}
}

// unchanged asserts nothing was written: no seal record, no genesis row.
func (e *restartChainEnv) unchanged(t *testing.T) {
	t.Helper()
	var seals, rows int64
	require.NoError(t, e.db.Model(&models.SystemMetadata{}).Where("key = ?", "audit_seals").Count(&seals).Error)
	require.NoError(t, e.db.Model(&models.AuditEvent{}).Count(&rows).Error)
	assert.Zero(t, seals, "no seal record")
	assert.Equal(t, int64(9), rows, "no genesis row")
}

func TestRestartChain_PlanPrinted_NothingWritten(t *testing.T) {
	e := newRestartChainEnv(t)
	e.forge(t, 5)
	restartChainSetFlags(5)
	out, err := e.run(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nothing was written")
	db, oerr := auditverify.OpenSQLiteReadOnlyInPlace(e.dbPath)
	require.NoError(t, oerr)
	defer db.Close() //nolint:errcheck
	p, perr := auditverify.PlanRestart(context.Background(), db, auditverify.Options{CheckpointKey: acceptLossTestKey}, 5)
	require.NoError(t, perr)
	p.RollbackCheck = "none"
	assert.Contains(t, out, "Plan digest: "+p.Digest())
	assert.Contains(t, out, "closes segment 1, ids #1..#9, and opens segment 2")
	assert.Contains(t, out, "#5 modified")
	assert.Contains(t, out, "rollback check: none")
	e.unchanged(t)

	assert.Contains(t, err.Error(), "--confirm --plan "+p.Digest())
}

func TestRestartChain_ConfirmWithStalePlanDigest_Refused(t *testing.T) {
	e := newRestartChainEnv(t)
	e.forge(t, 5)
	restartChainSetFlags(5)
	out, err := e.run(t)
	require.Error(t, err)
	stale := regexp.MustCompile(`Plan digest: ([0-9a-f]{64})`).FindStringSubmatch(out)
	require.Len(t, stale, 2)
	require.NoError(t, e.db.Exec("UPDATE audit_events SET request_id = ? WHERE id = 7", "req-edited").Error)
	restartChainConfirm, restartChainPlanDigest = true, stale[1]
	_, err = e.run(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the chain changed since the plan run")
	e.unchanged(t)
}

func TestRestartChain_ExpectFirstBrokenIDMismatch_Refused(t *testing.T) {
	e := newRestartChainEnv(t)
	e.forge(t, 5)
	restartChainSetFlags(6)
	_, err := e.run(t)
	require.ErrorIs(t, err, auditverify.ErrRestartRefused)
	assert.Contains(t, err.Error(), "the chain breaks at #5, not #6")
	e.unchanged(t)
}

func TestRestartChain_RefusesUnbrokenChain(t *testing.T) {
	e := newRestartChainEnv(t)
	restartChainSetFlags(5)
	_, err := e.run(t)
	require.ErrorIs(t, err, auditverify.ErrRestartRefused)
	assert.Contains(t, err.Error(), "nothing to restart")
	e.unchanged(t)
}

func TestRestartChain_NoAnchorSource_RequiresAcknowledgement(t *testing.T) {
	e := newRestartChainEnv(t)
	e.forge(t, 5)
	restartChainSetFlags(5)
	restartChainNoAnchorAck = false
	_, err := e.run(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--no-anchor-dir-acknowledged")
	e.unchanged(t)
}

func TestRestartChain_RequiresRecoveryKeyAndTwoNames(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func()
		want string
	}{
		"no expected id":     {func() { restartChainExpectFirst = 0 }, "--expect-first-broken-id is required"},
		"no approver":        {func() { restartChainApprover = "" }, "--approver is required"},
		"same name":          {func() { restartChainApprover = "OPS-oncall" }, "two different names"},
		"no reason":          {func() { restartChainReason = "" }, "--reason is required"},
		"bad evidence":       {func() { restartChainEvidence = "abc" }, "--evidence-sha256"},
		"key as value":       {func() { restartChainRecoveryKey = "the-key" }, `--recovery-key must be exactly "-"`},
		"passphrase stdin":   {func() { restartChainPassphrase.Stdin = true }, "the master passphrase cannot be"},
		"confirm no plan":    {func() { restartChainConfirm = true }, "--confirm requires --plan"},
		"confirm short plan": {func() { restartChainConfirm, restartChainPlanDigest = true, "abc" }, "--confirm requires --plan"},
	} {
		t.Run(name, func(t *testing.T) {
			resetRestartChainFlags(t)
			restartChainSetFlags(5)
			tc.edit()
			_, err := restartChainFlags()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
	resetRestartChainFlags(t)
	restartChainSetFlags(5)
	_, err := restartChainFlags()
	require.NoError(t, err, "the complete flag set is accepted")
}

// TestRestartChain_NoOnlineRoute: no non-test Go file outside the planner,
// the store writer, the core's write and resume and the offline command
// names the restart planner, writer, write, resume or unfinished check in its
// code (identifiers; a comment naming one is not a route), the writer is not
// on the storage interface, and neither the route registry nor the gRPC
// service names a restart. Like TestRepairRow_NoOnlineRoute it does not see a
// call made through reflection or a function value taken inside an allowed
// file. TestRestartChain_NoOnlineRoute_CoversEveryEntry checks the regex
// against the exported entry points.
func TestRestartChain_NoOnlineRoute(t *testing.T) {
	entry := regexp.MustCompile(`\b(PlanRestart|AppendAuditSegmentRestart|ApplyAuditSegmentRestart|ResumeAuditSegmentRestart|AuditSegmentRestartUnfinished)\b`)
	allowed := map[string]bool{
		"internal/auditverify/restart_plan.go":                  true,
		"internal/core/audit_seal_restart_apply.go":             true,
		"internal/storage/store/local_audit_segment_restart.go": true,
		"server/admin/audit_restart_chain.go":                   true,
	}
	_, onIface := reflect.TypeFor[corestorage.Storage]().MethodByName("AppendAuditSegmentRestart")
	assert.False(t, onIface, "the segment restart writer must not be on the storage interface")

	root := filepath.Join("..", "..")
	var scanned int
	var offenders []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && rel != "." || d.Name() == "node_modules" || d.Name() == "testdata" || rel == "operator" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(p) // #nosec G304 -- walking this repository's own sources
		if err != nil {
			return err
		}
		scanned++
		if goIdentMatches(data, entry) && !allowed[rel] {
			offenders = append(offenders, rel)
		}
		return nil
	})
	require.NoError(t, err)
	require.Greater(t, scanned, 1000, "the walk must cover the repository (run from server/admin)")
	assert.Empty(t, offenders, "only the offline command may reach a segment restart")
	for f := range allowed {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f))) // #nosec G304 -- a fixed path in this repository
		require.NoError(t, err)
		assert.True(t, goIdentMatches(data, entry), "%s: the allowed set is stale", f)
	}
	for _, f := range []string{"scripts/e2e/routes.json", "server/proto/keyorix.proto", "server/http/handlers/openapi.yaml"} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f))) // #nosec G304 -- a fixed path in this repository
		require.NoError(t, err)
		assert.NotRegexp(t, `(?i)restart[-_]?chain|SegmentRestart`, string(data), "%s names a restart route", f)
	}
}

// goIdentMatches reports whether an identifier of the Go source src matches
// re. Comments and string literals are not code and do not count.
func goIdentMatches(src []byte, re *regexp.Regexp) bool {
	fset := token.NewFileSet()
	var sc scanner.Scanner
	sc.Init(fset.AddFile("", fset.Base(), len(src)), src, nil, 0)
	for {
		_, tok, lit := sc.Scan()
		switch {
		case tok == token.EOF:
			return false
		case tok == token.IDENT && re.MatchString(lit):
			return true
		}
	}
}

// TestRestartChain_NoOnlineRoute_IdentScan: the scan sees a call and a
// function value, not a comment or a string naming the entry point.
func TestRestartChain_NoOnlineRoute_IdentScan(t *testing.T) {
	re := regexp.MustCompile(`\bAuditSegmentRestartUnfinished\b`)
	assert.True(t, goIdentMatches([]byte("package x\nfunc f() { c.AuditSegmentRestartUnfinished(ctx) }\n"), re))
	assert.True(t, goIdentMatches([]byte("package x\nvar g = (*core.KeyorixCore).AuditSegmentRestartUnfinished\n"), re))
	assert.False(t, goIdentMatches([]byte("package x\n// see AuditSegmentRestartUnfinished\n/* AuditSegmentRestartUnfinished */\nvar s = \"AuditSegmentRestartUnfinished\"\n"), re))
}
