//go:build !windows

package encryption

// rotation_shreds_migrate_backup_test.go: F8 of the keys audit. rotate-kek and
// migrate-provider keep the DEK wrapped under the old KEK as
// <dek_path>.migrate-backup.<ns>-<rand>, which nothing removed but a manual
// `migrate-provider cleanup`. ADR-010 says a DEK rotation leaves the old DEK
// nowhere on disk, but with the old passphrase (the one the operator rotated
// away from) that file still yielded the DEK. A committed DEK rotation now
// shreds those files; a failed one keeps them.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func plantMigrateBackup(t *testing.T, dir string) string {
	t.Helper()
	cur, err := os.ReadFile(filepath.Join(dir, "dek.key"))
	require.NoError(t, err)
	p := filepath.Join(dir, "dek.key.migrate-backup.1700000000000000000-abcd")
	require.NoError(t, os.WriteFile(p, cur, 0o600))
	return p
}

func TestRotateDEKWithSweep_Committed_ShredsMigrateBackups(t *testing.T) {
	km, dir := initKM(t, "passphrase-f8")
	backup := plantMigrateBackup(t, dir)
	unrelated := filepath.Join(dir, "other.key.migrate-backup.1-abcd")
	require.NoError(t, os.WriteFile(unrelated, []byte("x"), 0o600))

	require.NoError(t, km.RotateDEKWithSweep("passphrase-f8", func(_, _ *EncryptionService, _ string) error { return nil }))

	_, err := os.Stat(backup)
	require.True(t, os.IsNotExist(err), "the superseded DEK's migrate-backup must be gone after a committed rotation (stat: %v)", err)
	_, err = os.Stat(unrelated)
	require.NoError(t, err, "only this DEK's migrate-backups are removed")
}

func TestRotateDEKWithSweep_SweepFailed_KeepsMigrateBackups(t *testing.T) {
	km, dir := initKM(t, "passphrase-f8-fail")
	backup := plantMigrateBackup(t, dir)
	want, err := os.ReadFile(backup)
	require.NoError(t, err)

	sweepErr := errors.New("sweep failed")
	err = km.RotateDEKWithSweep("passphrase-f8-fail", func(_, _ *EncryptionService, _ string) error { return sweepErr })
	require.ErrorIs(t, err, sweepErr)

	got, err := os.ReadFile(backup)
	require.NoError(t, err, "a failed rotation keeps the migrate-backup: the old DEK is still the active one")
	require.Equal(t, want, got)
}

// TestRecoverInterruptedRotation_Promote_ShredsMigrateBackups: a rotation killed
// after its sweep committed is finished by boot recovery's promote, which shreds
// the migrate-backups as the live rotation would have.
func TestRecoverInterruptedRotation_Promote_ShredsMigrateBackups(t *testing.T) {
	const passphrase = "f8-recover-pass"
	db := newTestDB(t)
	svc, dir := newTestService(t, passphrase)
	backup := plantMigrateBackup(t, dir)
	nodeID := seedSecretNode(t, db, 1)
	seedSecretVersion(t, db, svc, nodeID, 1, 1, "v")

	prev := rotationCheckpoint
	rotationCheckpoint = func(label string) {
		if label == "sweep:after-sweep-commit" {
			panic(rotationCrash{label})
		}
	}
	func() {
		defer func() {
			rotationCheckpoint = prev
			if _, ok := recover().(rotationCrash); !ok {
				t.Fatal("expected the simulated crash to interrupt RotateDEKWithSweep")
			}
		}()
		_, _ = svc.RotateDEKWithSweep(passphrase, db)
	}()
	svc.Shutdown()
	_, err := os.Stat(backup)
	require.NoError(t, err, "premise: the kill came before the live rotation's own shred")

	rec := NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, dir)
	require.NoError(t, rec.RecoverInterruptedRotation(db))
	t.Cleanup(rec.Shutdown)
	_, err = os.Stat(backup)
	require.True(t, os.IsNotExist(err), "recovery's promote must shred the superseded DEK's migrate-backup (stat: %v)", err)
}
