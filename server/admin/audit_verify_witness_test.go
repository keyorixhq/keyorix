package admin

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
)

// verify-audit on the configured SQLite database compares it with the host's
// witness file (129-C11): a database the witness certifies more than is
// BROKEN. A --db copy is not the deployment's database and is not compared.
func TestVerifyAudit_ConfiguredSQLiteComparedWithWitness(t *testing.T) {
	resetVerifyAuditAndExportFlags(t)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "keyorix.db")
	seedCheckpointedDB(t, dbPath) // 5 events certified
	verifyAuditKeyFile = writeOfflineAnchorTestKeyFile(t, dir)

	configPathFlag = writeOfflineAnchorTestConfig(t, dir, dbPath, "")
	out, err := captureStdout(t, func() error { return runVerifyAudit(nil, nil) })
	require.NoError(t, err, "no witness yet: VALID\n%s", out)

	// The host certified 20 events before the database was replaced by this
	// older copy.
	cp := &auditverify.Checkpoint{ChainedEvents: 20, HeadID: 20, HeadHash: "aa", KeyVersion: "v1"}
	_, err = auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath),
		auditverify.EncodeHighWater(cp, auditverify.SignCheckpoint(cp, offlineAnchorTestKey)))
	require.NoError(t, err)

	out, err = captureStdout(t, func() error { return runVerifyAudit(nil, nil) })
	require.Error(t, err, out)
	assert.Contains(t, out, "BROKEN")
	assert.Contains(t, out, "older copy")

	verifyAuditDBPath = dbPath
	out, err = captureStdout(t, func() error { return runVerifyAudit(nil, nil) })
	require.NoError(t, err, "a --db copy is not compared with the deployment's witness\n%s", out)
}

func TestVerifyAuditWitnessPath(t *testing.T) {
	resetVerifyAuditAndExportFlags(t)
	storage := func(typ, path string) *config.Config {
		cfg := &config.Config{}
		cfg.Storage.Type = typ
		cfg.Storage.Database.Path = path
		return cfg
	}
	assert.Equal(t, auditverify.WitnessPath("/srv/k.db"), verifyAuditWitnessPath(storage("local", "/srv/k.db")))
	assert.Equal(t, auditverify.WitnessPath("./secrets.db"), verifyAuditWitnessPath(storage("sqlite", "")))
	assert.Empty(t, verifyAuditWitnessPath(storage("postgres", "")), "Postgres has no witness")
	assert.Empty(t, verifyAuditWitnessPath(nil))
	verifyAuditDBPath = "copy.db"
	assert.Empty(t, verifyAuditWitnessPath(storage("local", "/srv/k.db")), "--db names a copy")
}
