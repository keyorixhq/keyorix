package admin

// `admin verify-audit` on a chain with a repaired audit row (ADR draft
// docs/adr-draft-audit-modified-row-repair.md §5.4, #4824): exit code 5
// (REPAIRED), the text report lists the repair under its seal, and --json
// carries seals[].kind = "repair" with seals[].rows[]. The repaired fixture is
// written through internal/core.ApplyAuditRowRepair, on SQLite and, with
// KEYORIX_TEST_PG_DSN, PostgreSQL. The JSON shape of the repair seal is pinned
// by testdata/verify_audit_repaired_seal.golden.json (volatile values, such as
// times and hashes that depend on them, are replaced by placeholders).

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

var updateRepairGolden = flag.Bool("update-repair-golden", false, "rewrite server/admin/testdata/verify_audit_repaired_seal.golden.json")

const repairedGoldenPath = "testdata/verify_audit_repaired_seal.golden.json"

// seedRepairedChain writes 8 events and a checkpoint through the server write
// path, modifies row 3, and repairs it. db is closed by the caller.
func seedRepairedChain(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}))
	local := store.NewLocalStorage(db)
	c := core.NewKeyorixCore(local)
	c.SetAuditCheckpointKey(offlineAnchorTestKey, "v1")
	ctx := context.Background()
	tr := true
	for range 8 {
		require.NoError(t, local.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read", Description: "read", Success: &tr, ActorType: "user"}))
	}
	_, written, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)

	var orig, modified models.AuditEvent
	require.NoError(t, db.First(&orig, 3).Error)
	require.NoError(t, db.Exec("UPDATE audit_events SET description = ? WHERE id = 3", "forged").Error)
	require.NoError(t, db.First(&modified, 3).Error)
	_, err = c.ApplyAuditRowRepair(ctx, &core.AuditRowRepair{
		Rows: []core.AuditRowRepairRow{{CertifiedHash: orig.EntryHash, PinSource: "signed checkpoint #1", Modified: &modified, Original: &orig,
			OriginalSourceDigest: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}},
		Operator: "ops-oncall", Approver: "sec-officer", OSUser: "keyorix", Reason: "INC-77",
		Evidence: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}, func(ctx context.Context, o *models.AuditEvent) error { return db.WithContext(ctx).Save(o).Error })
	require.NoError(t, err)
}

// assertRepairedReport runs verify-audit (configured by the caller) as text and
// as --json and checks the exit code, the text lines and the JSON golden.
func assertRepairedReport(t *testing.T) {
	t.Helper()
	text, err := captureStdout(t, func() error { return runVerifyAudit(nil, nil) })
	var ec *exitCodeError
	require.ErrorAs(t, err, &ec, text)
	assert.Equal(t, 5, ec.code, "REPAIRED exits 5: %s", text)
	assert.Contains(t, text, "Verdict: REPAIRED\n")
	assert.Contains(t, text, "Seal records (accepted audit losses and repaired rows): 1 recorded, authenticated: true\n")
	assert.Regexp(t, `  repair seal #1 at \S+ by ops-oncall, approved by sec-officer; reason: INC-77; evidence sha256 0123456789abcdef`, text)
	assert.Regexp(t, `    audit event #3 was MODIFIED after it was written and restored from fedcba9876543210\S+ on \S+ by ops-oncall, approved by sec-officer; `+
		`modified bytes kept in the record \(sha256 [0-9a-f]{64}\); certified hash [0-9a-f]{64} \(signed checkpoint #1\)`, text)

	res, err := runVerifyAuditCapturingJSON(t)
	require.ErrorAs(t, err, &ec)
	assert.Equal(t, 5, ec.code)
	require.Len(t, res.Seal.Seals, 1)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	require.NoError(t, enc.Encode(normalizeRepairSeal(t, res.Seal.Seals[0])))
	got := buf.Bytes()
	if *updateRepairGolden {
		require.NoError(t, os.WriteFile(repairedGoldenPath, got, 0o600))
	}
	want, err := os.ReadFile(repairedGoldenPath)
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got), "regenerate with -update-repair-golden if the change is intended")
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// normalizeRepairSeal is the seal's --json object with its volatile values
// (the time, and the hashes that cover it) replaced by placeholders, each
// checked for its format first.
func normalizeRepairSeal(t *testing.T, seal any) map[string]any {
	t.Helper()
	b, err := json.Marshal(seal)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	placeholder := func(obj map[string]any, key string) {
		v, ok := obj[key].(string)
		require.True(t, ok, "%s is a string", key)
		require.Regexp(t, hex64, v, key)
		obj[key] = "<sha256>"
	}
	m["at"] = "<time>"
	placeholder(m, "digest")
	rows, ok := m["rows"].([]any)
	require.True(t, ok)
	for _, r := range rows {
		row := r.(map[string]any)
		placeholder(row, "certified_hash")
		placeholder(row, "modified_digest")
		mod := row["modified_row"].(map[string]any)
		placeholder(mod, "prev_hash")
		placeholder(mod, "entry_hash")
		mod["event_time_us"] = "<time>"
	}
	return m
}

func TestVerifyAudit_Repaired_ExitCode5_TextAndJSONGolden(t *testing.T) {
	resetVerifyAuditAndExportFlags(t)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "keyorix.db")
	db, err := gorm.Open(sqlitedialect.Open(dbPath), &gorm.Config{})
	require.NoError(t, err)
	seedRepairedChain(t, db)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	configPathFlag = writeOfflineAnchorTestConfig(t, dir, dbPath, "")
	verifyAuditKeyFile = writeOfflineAnchorTestKeyFile(t, dir)
	assertRepairedReport(t)
}

func TestVerifyAudit_Repaired_ExitCode5_TextAndJSONGolden_Postgres(t *testing.T) {
	resetVerifyAuditAndExportFlags(t)
	dsn := pgAdminIsolatedDatabaseDSN(t, pgAdminTestDSN(t))
	dir := t.TempDir()
	db, _ := openSealAnchorPG(t, dsn)
	seedRepairedChain(t, db)
	closeSealAnchorPG(t, db)

	verifyAuditPGDSN = dsn
	verifyAuditKeyFile = writeOfflineAnchorTestKeyFile(t, dir)
	assertRepairedReport(t)
}
