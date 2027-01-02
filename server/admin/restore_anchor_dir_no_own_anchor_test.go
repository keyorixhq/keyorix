package admin

// RESTORE-OFFLINE-B4-1 (deep review L2 of #6278): ADR-127 B4 offline. Once
// anchor publication has been on, a configured anchor directory that holds
// files but none signed under this deployment's checkpoint key reads BROKEN at
// the first server start (internal/core readAuditAnchorDir). `admin restore`
// now refuses that directory before anything is written, as it refuses an
// empty one, instead of installing a trail the server then reads BROKEN. The
// server's exceptions stay exceptions here: an untrusted seal record (the
// check before install refuses it with its own reason) and the window after a
// key change before the first anchor under the new key.
//
// Not t.Parallel(): package-level cobra flag vars and chdir (raEnv).

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// publishedArchive is a source that turned anchor publication on (its trail
// carries the marker) between two checkpoints, and its backup.
func (e *raEnv) publishedArchive(t *testing.T) (string, *models.AuditCheckpoint) {
	t.Helper()
	e.events(t, 3)
	e.checkpoint(t)
	e.c.SetAuditAnchorPublisher(auditanchor.New(t.TempDir()))
	require.NoError(t, e.c.StartAuditAnchorPublication(context.Background()))
	e.events(t, 3)
	cp := e.checkpoint(t)
	return e.backup(t), cp
}

func writeNotAnAnchor(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte("{not an anchor"), 0o600))
	return p
}

// sourceStartReport is the first server start on the source's database with
// dir as its anchor directory, and the full verification it then runs.
func (e *raEnv) sourceStartReport(t *testing.T, dir string) *core.AuditVerifyReport {
	t.Helper()
	c := core.NewKeyorixCore(e.st)
	c.SetAuditCheckpointKey(e.ckptKey, e.keyVersion(t))
	c.SetAuditAnchorPublisher(auditanchor.New(dir))
	require.NoError(t, c.StartAuditAnchorPublication(context.Background()))
	return fullAuditVerification(t, c)
}

// The finding: the configured directory's anchors were replaced by a file
// under another key, or by a file that is not an anchor. Refused with no
// override, naming the directory and the evidence step; nothing restored. The
// same directory reads BROKEN at a server start (the rule this mirrors). Red
// on main: the restore proceeded.
func TestAdminRestore_ConfiguredAnchorDir_NoOwnAnchor_Refused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, dir string)
	}{
		{"only an anchor under another key version", func(t *testing.T, dir string) {
			writeBundle(t, dir, "foreign.json", foreignEpochBundle(2))
		}},
		{"only a file that is not an anchor", func(t *testing.T, dir string) {
			writeNotAnAnchor(t, dir, "junk.json")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raRun(t, func(t *testing.T, e *raEnv) {
				archive, _ := e.publishedArchive(t)
				dir := t.TempDir()
				tc.plant(t, dir)
				configureAnchorDir(t, e.dstCfgPath, dir)
				setBoolFlag(t, &restoreAllowRollback, true) // no override applies

				out, err := e.restore(t, archive)
				require.Error(t, err, "output:\n%s", out)
				assert.Contains(t, err.Error(), "none of the 1 files in the anchor directory "+dir+" ("+config.AuditAnchorPublicationSettingName+")")
				assert.Contains(t, err.Error(), "is signed under this archive's checkpoint key, but this archive's audit trail carries system.audit_anchor_publication_enabled")
				assert.Contains(t, err.Error(), "move these files out of the anchor directory and keep them as evidence")
				e.requireNothingRestored(t)

				r := e.sourceStartReport(t, dir)
				assert.Equal(t, core.AuditVerifyStatusBroken, r.Status, "the server reads the same directory BROKEN: %s", r.Reason)
				assert.Contains(t, r.Reason, "none of the 1 files in the anchor directory")
			})
		})
	}
}

// forgedOwnKeyAnchor is cp exported into dir under the archive's key version
// with a signature that does not verify (issue #6547).
func (e *raEnv) forgedOwnKeyAnchor(t *testing.T, cp *models.AuditCheckpoint, dir, name string) string {
	t.Helper()
	return writeBundle(t, dir, name, &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents, HeadID: uint64(cp.HeadID),
		HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion, Signature: strings.Repeat("0", len(cp.Signature))})
}

// Issue #6547: a file that only claims the archive's key version, with a
// signature that does not verify, is not this deployment's anchor. The B4
// refusal (no override) applies, with and without --allow-rollback; before the
// fix the file counted as an own anchor and the older, overridable unbound
// refusal answered instead (with the flag the restore went through and the
// server then read the directory BROKEN).
func TestAdminRestore_ConfiguredAnchorDir_ForgedOwnKeyFile_Refused(t *testing.T) {
	for _, allowRollback := range []bool{false, true} {
		name := "without --allow-rollback"
		if allowRollback {
			name = "with --allow-rollback"
		}
		t.Run(name, func(t *testing.T) {
			raRun(t, func(t *testing.T, e *raEnv) {
				archive, cp := e.publishedArchive(t)
				dir := t.TempDir()
				e.forgedOwnKeyAnchor(t, cp, dir, "forged.json")
				configureAnchorDir(t, e.dstCfgPath, dir)
				setBoolFlag(t, &restoreAllowRollback, allowRollback)

				out, err := e.restore(t, archive)
				require.Error(t, err, "output:\n%s", out)
				assert.Contains(t, err.Error(), "none of the 1 files in the anchor directory "+dir+" ("+config.AuditAnchorPublicationSettingName+")")
				assert.Contains(t, err.Error(), "is signed under this archive's checkpoint key, but this archive's audit trail carries system.audit_anchor_publication_enabled")
				e.requireNothingRestored(t)

				r := e.sourceStartReport(t, dir)
				assert.Equal(t, core.AuditVerifyStatusBroken, r.Status, "the server reads the same directory BROKEN: %s", r.Reason)
			})
		})
	}
}

// What B4 does not refuse: no publication marker; this deployment's anchor
// beside foreign and junk files (it is also the KeyVersion classification's
// guard: the own anchor counts, the foreign one is a note); a directory given
// only with --anchor-dir (not the one the server reads).
func TestAdminRestore_ConfiguredAnchorDir_NoOwnAnchor_Unchanged(t *testing.T) {
	t.Run("no publication marker", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			e.events(t, 6)
			e.checkpoint(t)
			archive := e.backup(t)
			dir := t.TempDir()
			writeNotAnAnchor(t, dir, "junk.json")
			configureAnchorDir(t, e.dstCfgPath, dir)
			out, err := e.restore(t, archive)
			require.NoError(t, err, "output:\n%s", out)
		})
	})
	t.Run("own anchor beside a foreign-key anchor and junk", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			archive, cp := e.publishedArchive(t)
			dir := t.TempDir()
			e.anchor(t, cp, dir, "own.json")
			writeBundle(t, dir, "foreign.json", foreignEpochBundle(2))
			writeNotAnAnchor(t, dir, "junk.json")
			configureAnchorDir(t, e.dstCfgPath, dir)
			out, err := e.restore(t, archive)
			require.NoError(t, err, "output:\n%s", out)
			assert.Contains(t, out, dir+": 1 authenticate under this archive's key and seal list, 0 from before an accepted loss this archive holds (older, not counted), "+
				"1 signed under another key version (another key epoch or a stale replica; not trusted), 0 under this key but a seal list this archive does not hold, 1 not anchors")
		})
	})
	t.Run("--anchor-dir only", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			archive, _ := e.publishedArchive(t)
			dir := t.TempDir()
			writeNotAnAnchor(t, dir, "junk.json")
			setRestoreAnchorDirs(t, dir)
			out, err := e.restore(t, archive)
			require.NoError(t, err, "output:\n%s", out)
		})
	})
}

// rotatedArchive turns publication on, runs the real rotate-kek with pubDir as
// the source's anchor directory, starts a server on the new key over pubDir
// when started (it records the first anchor under the new key), and backs up
// under the new passphrase. The returned directory holds only the anchor
// under the replaced key.
func (e *raEnv) rotatedArchive(t *testing.T, pubDir string, started bool) (archive, oldOnly string) {
	t.Helper()
	e.c.SetAuditAnchorPublisher(auditanchor.New(t.TempDir()))
	require.NoError(t, e.c.StartAuditAnchorPublication(context.Background()))
	e.events(t, 10)
	oldOnly = t.TempDir()
	e.anchor(t, e.checkpoint(t), oldOnly, "anchor-old-epoch.json")
	e.rotateKEKWithAnchorDir(t, pubDir)
	if started {
		c, _ := e.newKeyCore(t)
		c.SetAuditAnchorPublisher(auditanchor.New(pubDir))
		require.NoError(t, c.StartAuditAnchorPublication(context.Background()))
		v, found, err := e.st.GetSystemMetadata(context.Background(), "audit_anchor_republished")
		require.NoError(t, err)
		require.True(t, found && v != "", "precondition: the start recorded the first anchor under the new key")
	}
	t.Setenv("KEYORIX_MASTER_PASSWORD", rotateAnchorNewPassphrase)
	t.Setenv(encryptionops.NewMasterPassphraseEnvVar, "")
	return e.backup(t), oldOnly
}

// The replaced-key window: after rotate-kek, before any anchor under the new
// key was published (the publication failed), a directory holding only the
// anchor under the replaced key is read not_proven by the server, which then
// publishes under the new key. The restore lets it through. Once rotate-kek
// has published under the new key and a server start on it has recorded that
// (the archive holds the record), the window is closed and the same directory
// is refused.
func TestAdminRestore_ConfiguredAnchorDir_NoOwnAnchor_ReplacedKeyWindow(t *testing.T) {
	t.Run("window open: proceeds", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			blocker := filepath.Join(t.TempDir(), "file")
			require.NoError(t, os.WriteFile(blocker, nil, 0o600))
			archive, oldOnly := e.rotatedArchive(t, filepath.Join(blocker, "anchors"), false)
			configureAnchorDir(t, e.dstCfgPath, oldOnly)
			out, err := e.restore(t, archive)
			require.NoError(t, err, "output:\n%s", out)
		})
	})
	t.Run("window closed: refused", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			archive, oldOnly := e.rotatedArchive(t, t.TempDir(), true)
			configureAnchorDir(t, e.dstCfgPath, oldOnly)
			out, err := e.restore(t, archive)
			require.Error(t, err, "output:\n%s", out)
			assert.Contains(t, err.Error(), "none of the 1 files in the anchor directory "+oldOnly)
			e.requireNothingRestored(t)
		})
	})
}
