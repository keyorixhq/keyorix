// backup_restore_test.go covers the file-writing half of admin restore (server/admin/restore.go):
// 0600-always + fsync on every restored file, and atomic temp-file-then-rename/link writes that
// leave an existing target unchanged on failure. The v1 archive reader these tests once sat beside
// was removed (KFZ-2026-186); v2 archive parsing is covered in internal/backupfmt.
//
// Not t.Parallel(): several tests here mutate the package-level cobra flag
// var restoreOverwriteExisting, matching this package's existing convention
// (see fuzz_encryption_command_fault_test.go's captureStdout doc comment).
package admin

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// resetRestoreOverwriteFlag restores restoreOverwriteExisting after a test
// that sets it, so state never leaks across tests (mirrors
// resetVerifyAuditAndExportFlags in audit_offline_anchor_test.go).
func resetRestoreOverwriteFlag(t *testing.T) {
	t.Helper()
	orig, origReplace := restoreOverwriteExisting, restoreReplaceExistingData
	t.Cleanup(func() { restoreOverwriteExisting, restoreReplaceExistingData = orig, origReplace })
}

// writeFormatVersionArchive writes a gzipped tar whose only entry is a MANIFEST.json declaring
// the given format_version -- enough for restore's dispatch (peekFormatVersion) to act on it.
func writeFormatVersionArchive(t *testing.T, path string, version int) {
	t.Helper()
	f, err := os.Create(path) // #nosec G304 -- test-controlled path under t.TempDir()
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	data := []byte(fmt.Sprintf(`{"format_version":%d}`, version))
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "MANIFEST.json", Mode: 0600, Typeflag: tar.TypeReg, Size: int64(len(data))}))
	_, err = tw.Write(data)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
}

// TestWriteRestoredFile_AlwaysWrites0600 is the "mode clamped" case (#2099
// review item 2): writeRestoredFile no longer takes a mode argument at all
// -- every restored file is restoreFileMode regardless of what the archive's
// manifest recorded for it.
func TestWriteRestoredFile_AlwaysWrites0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "restored.key")
	require.NoError(t, writeRestoredFile(path, []byte("secret"), "20260101T000000Z"))

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(restoreFileMode), info.Mode().Perm())

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "secret", string(got))
}

func TestWriteRestoredFile_OverwriteExisting_MovesAsideNotTruncates(t *testing.T) {
	resetRestoreOverwriteFlag(t)
	restoreOverwriteExisting = true

	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.db")
	require.NoError(t, os.WriteFile(path, []byte("old-data"), 0600))

	ts := "20260102T030405Z"
	require.NoError(t, writeRestoredFile(path, []byte("new-data"), ts))

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "new-data", string(got))

	aside := path + ".pre-restore-" + ts
	gotAside, err := os.ReadFile(aside)
	require.NoError(t, err, "the pre-existing file must be moved aside, not discarded")
	require.Equal(t, "old-data", string(gotAside))
}

func TestWriteRestoredFile_NoOverwrite_RefusesConcurrentNonEmptyFile(t *testing.T) {
	resetRestoreOverwriteFlag(t)
	restoreOverwriteExisting = false

	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.db")
	require.NoError(t, os.WriteFile(path, []byte("someone-else-wrote-this"), 0600))

	err := writeRestoredFile(path, []byte("new-data"), "20260101T000000Z")
	require.Error(t, err)

	got, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, "someone-else-wrote-this", string(got), "a refused write must not touch the existing file")
}

func TestWriteRestoredFile_NoOverwrite_ReplacesEmptyPlaceholder(t *testing.T) {
	resetRestoreOverwriteFlag(t)
	restoreOverwriteExisting = false

	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.db")
	require.NoError(t, os.WriteFile(path, nil, 0600)) // 0-byte placeholder

	require.NoError(t, writeRestoredFile(path, []byte("new-data"), "20260101T000000Z"))

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "new-data", string(got))
}

// TestWriteRestoredFile_FailureLeavesTargetUnchanged is the #2099 review's
// own example (item 3/6): "a crash midway (e.g. key file ok, DB write
// fails) leaves the target unchanged." The DB file's directory is made
// unwritable AFTER an existing (empty) placeholder is created there, so the
// temp-file-then-link write for dbPath fails, while a sibling key file
// write (different, writable directory) succeeds -- proving the atomic
// write leaves dbPath's prior content exactly as it was.
func TestWriteRestoredFile_FailureLeavesTargetUnchanged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses directory write permissions")
	}
	resetRestoreOverwriteFlag(t)
	restoreOverwriteExisting = false

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "dek.key")

	dbDir := filepath.Join(dir, "dbdir")
	dbPath := filepath.Join(dbDir, "secrets.db")
	require.NoError(t, os.MkdirAll(dbDir, 0750))
	require.NoError(t, os.WriteFile(dbPath, nil, 0600)) // pre-existing empty placeholder
	require.NoError(t, os.Chmod(dbDir, 0500))           // read+execute only: no new files can be created
	t.Cleanup(func() { _ = os.Chmod(dbDir, 0750) })     // let t.TempDir() clean up afterward

	ts := "20260101T000000Z"

	require.NoError(t, writeRestoredFile(keyPath, []byte("key-bytes"), ts))
	got, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	require.Equal(t, "key-bytes", string(got))

	err = writeRestoredFile(dbPath, []byte("new-db-bytes"), ts)
	require.Error(t, err)

	require.NoError(t, os.Chmod(dbDir, 0750))
	info, statErr := os.Stat(dbPath)
	require.NoError(t, statErr)
	require.Zero(t, info.Size(), "target must be left unchanged (still empty) after a failed restore write")
}

// --- test-only archive construction helpers ---
