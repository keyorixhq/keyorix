package admin

// `admin audit repair-row` (audit_repair_row.go) driven the way the command
// drives internal/core, against a real store on SQLite and, with
// KEYORIX_TEST_PG_DSN, PostgreSQL (ADR draft
// docs/adr-draft-audit-modified-row-repair.md §5.1-5.3, #4824): nothing is
// written without --confirm, the confirmed run restores the row from each kind
// of --original copy, and the offline verifier then exits 5 (REPAIRED), never 0.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

var repairRowTestRecoveryKey = func() string {
	k, err := recoverykey.Generate()
	if err != nil {
		panic(err)
	}
	return k
}()

func resetRepairRowFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		repairRowIDs, repairRowOriginal, repairRowOperator, repairRowApprover = nil, "", "", ""
		repairRowReason, repairRowEvidence, repairRowRecoveryKey, repairRowResumeSeal = "", "", "", ""
		repairRowConfirm, repairRowPassphrase.Stdin, repairRowPassphrase.FDSet, repairRowPassphrase.FD = false, false, false, 0
	}
	reset()
	t.Cleanup(reset)
}

func repairRowSetFlags(original string, ids ...uint) {
	repairRowIDs, repairRowOriginal = ids, original
	repairRowOperator, repairRowApprover = "ops-oncall", "sec-officer"
	repairRowReason = "INC-77: description rewritten"
	repairRowEvidence = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	repairRowRecoveryKey = "-"
}

// repairRowEnv is a checkpointed 10-row chain (rows 11 and 12 written after
// the checkpoint) with a recovery key, on one backend.
type repairRowEnv struct {
	typ, dbPath, dsn, dir string
	db                    *gorm.DB
	st                    *storelib.LocalStorage
}

func repairRowSeed(t *testing.T, e *repairRowEnv) {
	t.Helper()
	require.NoError(t, e.db.AutoMigrate(&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}, &models.RecoveryKeyRecord{}))
	e.st = storelib.NewLocalStorage(e.db)
	ctx := context.Background()
	ok := true
	write := func(n int) {
		for range n {
			require.NoError(t, e.st.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read", Description: "read",
				Success: &ok, ActorType: "test", EventTime: time.Now().UTC()}))
		}
	}
	write(10)
	c := core.NewKeyorixCore(e.st)
	c.SetAuditCheckpointKey(acceptLossTestKey, "v1")
	_, _, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	write(2)
	require.NoError(t, e.st.SetRecoveryKeyRecord(ctx, &models.RecoveryKeyRecord{KeyHash: recoverykey.Hash(repairRowTestRecoveryKey), KeyVersion: 1}))
}

// repairRowBackends runs body on SQLite and, with KEYORIX_TEST_PG_DSN, on
// PostgreSQL (an isolated database each).
func repairRowBackends(t *testing.T, body func(t *testing.T, e *repairRowEnv)) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Run("sqlite", func(t *testing.T) { body(t, repairRowSQLite(t)) })
	t.Run("postgres", func(t *testing.T) {
		resetRepairRowFlags(t)
		dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
		db, _ := openSealAnchorPG(t, dsn)
		t.Cleanup(func() { closeSealAnchorPG(t, db) })
		e := &repairRowEnv{typ: "postgres", dsn: dsn, dir: t.TempDir(), db: db}
		repairRowSeed(t, e)
		body(t, e)
	})
}

func repairRowSQLite(t *testing.T) *repairRowEnv {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	resetRepairRowFlags(t)
	dir := t.TempDir()
	e := &repairRowEnv{typ: "local", dbPath: filepath.Join(dir, "secrets.db"), dir: dir}
	db, err := gorm.Open(sqlite.Open(e.dbPath), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	e.db = db
	repairRowSeed(t, e)
	return e
}

// run is runRepairRow after the lock and the key derivation.
func (e *repairRowEnv) run(t *testing.T, key string) error {
	t.Helper()
	req, err := repairRowFlags()
	if err != nil {
		return err
	}
	if req, err = withRepairOriginal(req); err != nil {
		return err
	}
	ctx := context.Background()
	if err := checkRepairRecoveryKey(ctx, e.st, key); err != nil {
		return err
	}
	return repairRow(ctx, e.typ, e.dbPath, e.st, acceptLossTestKey, "v1", req)
}

func (e *repairRowEnv) verify(t *testing.T) *auditverify.Result {
	t.Helper()
	var ro *auditverify.DB
	var err error
	if e.typ == "postgres" {
		ro, err = auditverify.OpenPostgres(e.dsn)
	} else {
		ro, err = auditverify.OpenSQLiteReadOnly(e.dbPath)
	}
	require.NoError(t, err)
	defer ro.Close() //nolint:errcheck
	r, err := auditverify.Verify(context.Background(), ro, auditverify.Options{CheckpointKey: acceptLossTestKey})
	require.NoError(t, err)
	return r
}

func (e *repairRowEnv) row(t *testing.T, id uint) *models.AuditEvent {
	t.Helper()
	var r models.AuditEvent
	require.NoError(t, e.db.First(&r, id).Error)
	return &r
}

// modify changes row id after it was written and returns the original.
func (e *repairRowEnv) modify(t *testing.T, id uint) *models.AuditEvent {
	t.Helper()
	orig := e.row(t, id)
	require.NoError(t, e.db.Exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged by a database writer", id).Error)
	return orig
}

// writeJSON writes rows as an audit_events JSON export (Go field names).
func (e *repairRowEnv) writeJSON(t *testing.T, rows ...*models.AuditEvent) string {
	t.Helper()
	data, err := json.Marshal(rows)
	require.NoError(t, err)
	p := filepath.Join(e.dir, "rows.json")
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

var repairRowDigestRE = regexp.MustCompile(`--resume-seal ([0-9a-f]{64})`)

// TestRepairRow_Command_NothingWithoutConfirmThenRepaired: the plan writes
// nothing; --confirm restores the row; verify-audit then exits 5 (REPAIRED)
// and checkpoints resume.
func TestRepairRow_Command_NothingWithoutConfirmThenRepaired(t *testing.T) {
	repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
		orig := e.modify(t, 5)
		require.Equal(t, auditverify.VerdictBroken, e.verify(t).Verdict)
		repairRowSetFlags(e.writeJSON(t, orig), 5)

		before := acceptLossWrites(t, e.db, e.dbPath)
		err := e.run(t, repairRowTestRecoveryKey)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing was written: re-run with --confirm")
		assert.Equal(t, before, acceptLossWrites(t, e.db, e.dbPath))

		repairRowConfirm = true
		require.NoError(t, e.run(t, repairRowTestRecoveryKey))
		assert.Equal(t, orig.Description, e.row(t, 5).Description)
		r := e.verify(t)
		assert.Equal(t, auditverify.VerdictRepaired, r.Verdict, r.Reason)
		assert.Equal(t, 5, r.ExitCode())

		c := core.NewKeyorixCore(e.st)
		c.SetAuditCheckpointKey(acceptLossTestKey, "v1")
		ok := true
		require.NoError(t, e.st.LogAuditEvent(context.Background(), &models.AuditEvent{EventType: "secret.read", Description: "read", Success: &ok, ActorType: "test", EventTime: time.Now().UTC()}))
		_, written, err := c.WriteAuditCheckpoint(context.Background())
		require.NoError(t, err)
		assert.True(t, written, "checkpoints resume after the repair")
		assert.Equal(t, auditverify.VerdictRepaired, e.verify(t).Verdict, "never valid again")
	})
}

// TestRepairRow_OriginalSources: each kind of --original copy is read and
// its row restored; the PostgreSQL leg reads a plain pg_dump and a JSON
// export, the SQLite leg also an admin backup archive and a database copy.
func TestRepairRow_OriginalSources(t *testing.T) {
	repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
		sources := map[string]func(t *testing.T, e *repairRowEnv, orig *models.AuditEvent) string{
			"pg_dump (plain format)": repairRowWritePGDump,
			"JSON row export":        repairRowWriteCanonicalJSON,
		}
		if e.typ == "local" {
			sources["admin backup archive"] = repairRowWriteArchive
			sources["SQLite database copy"] = func(t *testing.T, e *repairRowEnv, _ *models.AuditEvent) string {
				p := filepath.Join(e.dir, fmt.Sprintf("copy-%d.db", time.Now().UnixNano()))
				require.NoError(t, e.db.Exec("VACUUM INTO ?", p).Error)
				return p
			}
		}
		id := uint(2)
		for kind, write := range sources {
			orig := e.row(t, id)
			p := write(t, e, orig)
			e.modify(t, id)
			o, err := readRepairOriginal(p, []uint{id})
			require.NoError(t, err, kind)
			assert.Equal(t, kind, o.Kind)
			assert.Equal(t, storelib.ComputeAuditEntryHash(orig, orig.PrevHash), storelib.ComputeAuditEntryHash(o.Rows[id], o.Rows[id].PrevHash), "%s: the copy's row recomputes to the original", kind)
			repairRowSetFlags(p, id)
			repairRowConfirm = true
			require.NoError(t, e.run(t, repairRowTestRecoveryKey), kind)
			assert.Equal(t, orig.Description, e.row(t, id).Description, kind)
			id++
		}
		r := e.verify(t)
		assert.Equal(t, auditverify.VerdictRepaired, r.Verdict, r.Reason)
	})
}

func repairRowWritePGDump(t *testing.T, e *repairRowEnv, o *models.AuditEvent) string {
	t.Helper()
	u := func(p *uint) string {
		if p == nil {
			return `\N`
		}
		return fmt.Sprint(*p)
	}
	b := func(p *bool) string {
		if p == nil {
			return `\N`
		}
		if *p {
			return "t"
		}
		return "f"
	}
	i16 := func(p *int16) string {
		if p == nil {
			return `\N`
		}
		return fmt.Sprint(*p)
	}
	esc := strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`)
	line := strings.Join([]string{fmt.Sprint(o.ID), esc.Replace(o.EventType), u(o.UserID), u(o.SecretNodeID), u(o.ProjectID), esc.Replace(o.IPAddress),
		esc.Replace(o.Description), b(o.Success), o.EventTime.UTC().Format("2006-01-02 15:04:05.999999-07"), esc.Replace(o.Diff), u(o.ImpersonatedBy),
		u(o.ActingAs), b(&o.Impersonation), esc.Replace(o.ActorType), u(o.MachineIdentityID), `\N`, o.PrevHash, o.EntryHash, i16(o.HashVersion)}, "\t")
	dump := "--\n-- PostgreSQL database dump\n--\n\nCOPY public.audit_events (id, event_type, user_id, secret_node_id, project_id, ip_address, description, success, event_time, diff, impersonated_by, acting_as, impersonation, actor_type, machine_identity_id, request_id, prev_hash, entry_hash, hash_version) FROM stdin;\n" +
		line + "\n\\.\n\n"
	p := filepath.Join(e.dir, fmt.Sprintf("dump-%d.sql", o.ID))
	require.NoError(t, os.WriteFile(p, []byte(dump), 0o600))
	return p
}

// repairRowWriteCanonicalJSON writes the row in the canonical form a repair
// record keeps (snake_case keys, event_time_us), as NDJSON.
func repairRowWriteCanonicalJSON(t *testing.T, e *repairRowEnv, o *models.AuditEvent) string {
	t.Helper()
	c := core.AuditRowContent{ID: o.ID, EventType: o.EventType, UserID: o.UserID, SecretNodeID: o.SecretNodeID, ProjectID: o.ProjectID, IPAddress: o.IPAddress,
		Description: o.Description, Success: o.Success, EventTimeMicros: o.EventTime.UnixMicro(), Diff: o.Diff, ImpersonatedBy: o.ImpersonatedBy,
		ActingAs: o.ActingAs, Impersonation: o.Impersonation, ActorType: o.ActorType, MachineIdentityID: o.MachineIdentityID, PrevHash: o.PrevHash, EntryHash: o.EntryHash, HashVersion: o.HashVersion}
	other := c
	other.ID++
	var buf bytes.Buffer
	for _, x := range []core.AuditRowContent{other, c} {
		line, err := json.Marshal(x)
		require.NoError(t, err)
		buf.Write(append(line, '\n'))
	}
	p := filepath.Join(e.dir, fmt.Sprintf("rows-%d.ndjson", o.ID))
	require.NoError(t, os.WriteFile(p, buf.Bytes(), 0o600))
	return p
}

// repairRowWriteArchive writes an `admin backup` v2 archive holding the
// audit_events table as it is now (the manifest is not signed: repair-row
// checks each row's hash, not the archive's signature).
func repairRowWriteArchive(t *testing.T, e *repairRowEnv, _ *models.AuditEvent) string {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, e.db.Order("id").Find(&rows).Error)
	var nd bytes.Buffer
	for _, r := range rows {
		line, err := json.Marshal(r)
		require.NoError(t, err)
		nd.Write(append(line, '\n'))
	}
	sum := sha256.Sum256(nd.Bytes())
	m := backupfmt.Manifest{Tables: []backupfmt.TableEntry{{Name: "audit_events", TarName: "tables/audit_events.ndjson", RowCount: int64(len(rows)),
		UncompressedSize: int64(nd.Len()), SHA256: hex.EncodeToString(sum[:])}}}
	man, err := json.Marshal(m)
	require.NoError(t, err)
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for _, f := range []struct {
		name string
		data []byte
	}{{"MANIFEST.json", man}, {"tables/audit_events.ndjson", nd.Bytes()}} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data)), Typeflag: tar.TypeReg}))
		_, err := tw.Write(f.data)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	p := filepath.Join(e.dir, fmt.Sprintf("backup-%d.tar.gz", time.Now().UnixNano()))
	require.NoError(t, os.WriteFile(p, out.Bytes(), 0o600))
	return p
}

// TestRepairRow_Command_OriginalHashMismatch_Refused: a copy with one byte
// changed is refused and nothing is written.
func TestRepairRow_Command_OriginalHashMismatch_Refused(t *testing.T) {
	repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
		orig := e.modify(t, 5)
		bad := *orig
		bad.Description = strings.Replace(bad.Description, "r", "R", 1)
		repairRowSetFlags(e.writeJSON(t, &bad), 5)
		repairRowConfirm = true
		before := acceptLossWrites(t, e.db, e.dbPath)
		err := e.run(t, repairRowTestRecoveryKey)
		require.ErrorIs(t, err, core.ErrAuditRowRepairRefused)
		assert.Contains(t, err.Error(), "this copy is not the original either")
		assert.Equal(t, before, acceptLossWrites(t, e.db, e.dbPath))
		assert.Equal(t, auditverify.VerdictBroken, e.verify(t).Verdict)
	})
}

// TestRepairRow_Command_Unpinned_Refused: row 12 was written after the only
// checkpoint and mark, so no signed artifact fixes its original hash.
func TestRepairRow_Command_Unpinned_Refused(t *testing.T) {
	repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
		orig := e.modify(t, 12)
		repairRowSetFlags(e.writeJSON(t, orig), 12)
		repairRowConfirm = true
		err := e.run(t, repairRowTestRecoveryKey)
		require.ErrorIs(t, err, core.ErrAuditRowRepairRefused)
		assert.Contains(t, err.Error(), "its original hash cannot be proven")
		assert.Contains(t, err.Error(), "audit-chain-break-runbook.md §7")
	})
}

// TestRepairRow_RequiresRecoveryKeyAndApprover: the recovery key from stdin
// (never a value, never with the passphrase on stdin), a matching key and a
// recovery-key record, and a named approver are each required.
func TestRepairRow_RequiresRecoveryKeyAndApprover(t *testing.T) {
	repairRowBackends(t, func(t *testing.T, e *repairRowEnv) {
		orig := e.modify(t, 5)
		p := e.writeJSON(t, orig)
		refused := func(want string, key string, set func()) {
			t.Helper()
			repairRowSetFlags(p, 5)
			repairRowConfirm = true
			set()
			before := acceptLossWrites(t, e.db, e.dbPath)
			err := e.run(t, key)
			require.Error(t, err)
			assert.Contains(t, err.Error(), want)
			assert.Equal(t, before, acceptLossWrites(t, e.db, e.dbPath))
			resetRepairRowFlags(t)
		}
		refused("--approver is required", repairRowTestRecoveryKey, func() { repairRowApprover = "" })
		refused(`--recovery-key must be exactly "-"`, repairRowTestRecoveryKey, func() { repairRowRecoveryKey = repairRowTestRecoveryKey })
		refused(`--recovery-key must be exactly "-"`, repairRowTestRecoveryKey, func() { repairRowRecoveryKey = "" })
		refused("the master passphrase cannot be", repairRowTestRecoveryKey, func() { repairRowPassphrase.Stdin = true })
		refused("the master passphrase cannot be", repairRowTestRecoveryKey, func() { repairRowPassphrase.FDSet, repairRowPassphrase.FD = true, 0 })
		refused("the recovery key does not match", "not-the-recovery-key", func() {})
		require.NoError(t, e.db.Exec("DELETE FROM recovery_key_records").Error)
		refused("no recovery key has been generated", repairRowTestRecoveryKey, func() {})
	})
}

func TestRepairRow_SameNameForBoth_Refused(t *testing.T) {
	resetRepairRowFlags(t)
	for _, approver := range []string{"ops-oncall", "OPS-ONCALL", " ops-oncall "} {
		repairRowSetFlags("rows.json", 5)
		repairRowApprover = approver
		_, err := repairRowFlags()
		require.Error(t, err, approver)
		assert.Contains(t, err.Error(), "two different people")
	}
}

// TestRepairRow_Command_CrashThenResume: a run stopped after the record (the
// row write fails) reads broken; the plain re-run writes nothing and prints
// the digest; --resume-seal with the same copy completes it. SQLite only (the
// crash is a trigger); every step on both backends is
// internal/core's TestRepairRow_CrashAtEachStep_ReadsBrokenThenResumes.
func TestRepairRow_Command_CrashThenResume(t *testing.T) {
	{
		e := repairRowSQLite(t)
		orig := e.modify(t, 5)
		p := e.writeJSON(t, orig)
		require.NoError(t, e.db.Exec(`CREATE TRIGGER repair_row_crash BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'injected crash'); END`).Error)
		repairRowSetFlags(p, 5)
		repairRowConfirm = true
		err := e.run(t, repairRowTestRecoveryKey)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "without --confirm")
		require.NoError(t, e.db.Exec(`DROP TRIGGER repair_row_crash`).Error)
		assert.Equal(t, auditverify.VerdictBroken, e.verify(t).Verdict, "a repair stopped part way reads broken")

		before := acceptLossWrites(t, e.db, e.dbPath)
		err = e.run(t, repairRowTestRecoveryKey)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing was written")
		m := repairRowDigestRE.FindStringSubmatch(err.Error())
		require.Len(t, m, 2, err.Error())
		assert.Equal(t, before, acceptLossWrites(t, e.db, e.dbPath))

		// accept-loss does not complete a repair record.
		resetAcceptLossFlags(t)
		acceptLossFlags(5)
		acceptLossConfirm = true
		acceptLossBrokenIDs = nil
		cfg := &config.Config{}
		cfg.Storage.Type, cfg.Storage.Database.Path = "local", e.dbPath
		req, err := acceptLossRequest()
		require.NoError(t, err)
		err = acceptLoss(context.Background(), cfg, e.st, acceptLossTestKey, "v1", req)
		require.ErrorIs(t, err, core.ErrAuditLossRefused)
		assert.Contains(t, err.Error(), "complete it with admin audit repair-row")

		repairRowResumeSeal = m[1]
		require.NoError(t, e.run(t, repairRowTestRecoveryKey))
		r := e.verify(t)
		assert.Equal(t, auditverify.VerdictRepaired, r.Verdict, r.Reason)
	}
}
