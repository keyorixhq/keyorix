package main

// kek_epoch_cross_replica_postgres_test.go: #4992 on PostgreSQL. Two server
// replicas on one database, each with its own key directory (a copy of the
// first one's). Host A runs `admin encryption rotate-kek`; replica B's key
// directory is not updated and B is started with its old key files and the old
// passphrase. B opens the same DEK, so the DEK epoch passes; its audit key is
// the old KEK's. B must be refused at start, before it writes a checkpoint or
// the verification state (kek_epoch_stale_replica_test.go has the helpers and
// the SQLite shape).
//
// Gated on KEYORIX_TEST_PG_DSN, like every other Postgres test in this package.

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/stretchr/testify/require"
)

func TestKEKEpoch_StaleReplicaRefusedAfterRotateKEK_Postgres(t *testing.T) {
	dsn := adminPgIsolatedDatabaseDSN(t, adminPgTestDSN(t))
	keysA := t.TempDir()
	keysB := t.TempDir()
	cfgA := dekEpochReplicaConfig(dsn, keysA)
	cfgB := dekEpochReplicaConfig(dsn, keysB)
	kekFenceMigrate(t, cfgA)
	t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceOldPassphrase)

	a, err := initializeEncryption(cfgA, nil)
	require.NoError(t, err, "replica A first boot")
	a.Shutdown()
	kekFenceCopyKeyDir(t, keysA, keysB)
	b, err := initializeEncryption(cfgB, nil)
	require.NoError(t, err, "replica B boot on the same key set")
	b.Shutdown()

	// Both stopped (the runbook), rotate-kek on host A only.
	t.Setenv(encryptionops.NewMasterPassphraseEnvVar, kekFenceNewPassphrase)
	require.NoError(t, encryptionops.RotateKEKWithConfig(cfgA, true, crypto.PassphraseSource{}, crypto.PassphraseSource{}), "rotate-kek on host A")

	db := openTestSecretsDBPostgres(t, dsn)
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	before := kekFenceSnapshot(t, db)
	require.NotEmpty(t, before.state, "fixture: rotate-kek carried the audit verification state over, so a stale write would change it")

	// B, missed by the key distribution: old key files, old passphrase.
	stale, err := initializeEncryption(cfgB, nil)
	if err == nil {
		stale.Shutdown()
		t.Fatalf("replica B on the pre-rotation key files and passphrase started after rotate-kek on host A; its first audit " +
			"checkpoint re-signs the verification state under the old audit key and every replica on the new key set reads audit verify as BROKEN (#4992)")
	}
	requireKEKFenceRefusal(t, err)
	t.Logf("replica B refused: %v", err)
	require.Equal(t, before, kekFenceSnapshot(t, db), "a refused replica wrote audit checkpoint or verification state")

	// A on the new key set starts; so does B once it has A's key files and the
	// new passphrase (the fix the refusal names).
	t.Setenv("KEYORIX_MASTER_PASSWORD", kekFenceNewPassphrase)
	a2, err := initializeEncryption(cfgA, nil)
	require.NoError(t, err, "replica A on the new key set")
	a2.Shutdown()
	kekFenceCopyKeyDir(t, keysA, keysB)
	b2, err := initializeEncryption(cfgB, nil)
	require.NoError(t, err, "replica B after copying the current key files")
	b2.Shutdown()
}
