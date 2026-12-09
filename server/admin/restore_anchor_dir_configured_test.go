package admin

// ADR-129 §5.1 and §5.3 (finding 129-C1): `admin restore` reads the
// configured audit.anchor_publication.dir whether or not --anchor-dir is
// given. Real backup, real restore, SQLite and PostgreSQL
// (KEYORIX_TEST_PG_DSN), the harness of restore_anchor_dir_test.go.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/config"
)

// configureAnchorDir sets audit.anchor_publication.dir in the config file at
// cfgPath (appended; the test configs have no audit section).
func configureAnchorDir(t *testing.T, cfgPath, dir string) {
	t.Helper()
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = fmt.Fprintf(f, "audit:\n  anchor_publication:\n    dir: %q\n", dir)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	require.Equal(t, dir, cfg.Audit.AnchorPublication.Dir, "test bug: the key did not load")
}

// The finding's measured case: an archive behind the newest anchor in the
// configured directory, no --anchor-dir. Refused, naming the anchor file and
// the setting, nothing restored. Red on main: exit 0.
func TestAdminRestore_ConfiguredAnchorDir_OlderArchiveRefusedWithoutFlag(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		dir := t.TempDir()
		archive, anchor := e.archiveTenThenAnchorThirteen(t, dir)
		configureAnchorDir(t, e.dstCfgPath, dir)

		out, err := e.restore(t, archive)
		require.Error(t, err, "a restore behind the configured directory's newest anchor must be refused; output:\n%s", out)
		assert.Contains(t, err.Error(), "3 event(s) BEHIND")
		assert.Contains(t, err.Error(), anchor, "the refusal names the anchor file")
		assert.Contains(t, out, "anchors read from: "+dir)
		e.requireNothingRestored(t)
	})
}

// An --anchor-dir does not replace the configured directory: both are read
// and the newest anchor of all of them counts, so passing some other
// directory is no way around the configured one.
func TestAdminRestore_ConfiguredAnchorDir_FlagDoesNotReplaceIt(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		dir := t.TempDir()
		archive, anchor := e.archiveTenThenAnchorThirteen(t, dir)
		configureAnchorDir(t, e.dstCfgPath, dir)
		other := t.TempDir()
		setRestoreAnchorDirs(t, other)

		out, err := e.restore(t, archive)
		require.Error(t, err, "output:\n%s", out)
		assert.Contains(t, err.Error(), anchor)
		assert.Contains(t, out, "anchors read from: "+dir+", "+other)
		e.requireNothingRestored(t)
	})
}

// An archive at the newest anchor in the configured directory restores, and
// the output says the directory was read.
func TestAdminRestore_ConfiguredAnchorDir_MatchingArchiveRestores(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		dir := t.TempDir()
		e.events(t, 10)
		e.anchor(t, e.checkpoint(t), dir, "anchor-10.json")
		archive := e.backup(t)
		configureAnchorDir(t, e.dstCfgPath, dir)

		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)
		assert.Contains(t, out, "anchors read from: "+dir)
		assert.Contains(t, out, "1 authenticate under this archive's key and seal list")
	})
}

// Directory not configured and no flag: unchanged, the older archive is
// restored (nothing outside the database says it is old).
func TestAdminRestore_NoAnchorDirConfigured_Unchanged(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		archive, _ := e.archiveTenThenAnchorThirteen(t, t.TempDir())
		out, err := e.restore(t, archive)
		require.NoError(t, err, "output:\n%s", out)
		assert.NotContains(t, out, "anchors read from")
	})
}

// Fail-closed cases (ADR-129 §5.6): a configured directory that is missing,
// an --anchor-dir given as an empty string, a configured directory that is
// the one the database lives in, and a configured directory that holds no
// anchor while the archive's trail carries the publication marker. Each is
// refused before anything is restored.
func TestAdminRestore_ConfiguredAnchorDir_FailClosed(t *testing.T) {
	t.Run("configured directory missing", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			e.events(t, 3)
			e.checkpoint(t)
			archive := e.backup(t)
			missing := filepath.Join(t.TempDir(), "not-mounted")
			configureAnchorDir(t, e.dstCfgPath, missing)
			out, err := e.restore(t, archive)
			require.Error(t, err, "output:\n%s", out)
			assert.Contains(t, err.Error(), missing)
			assert.Contains(t, err.Error(), config.AuditAnchorPublicationSettingName)
			e.requireNothingRestored(t)
		})
	})
	t.Run("empty --anchor-dir", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			e.events(t, 3)
			e.checkpoint(t)
			archive := e.backup(t)
			setRestoreAnchorDirs(t, "")
			out, err := e.restore(t, archive)
			require.Error(t, err, "output:\n%s", out)
			assert.Contains(t, err.Error(), "--anchor-dir was given an empty path")
			e.requireNothingRestored(t)
		})
	})
	t.Run("configured directory is the database directory", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			if e.backend == "postgres" {
				t.Skip("PostgreSQL has no database directory on this host; the key-file directory case is the same code path")
			}
			e.events(t, 3)
			e.checkpoint(t)
			archive := e.backup(t)
			configureAnchorDir(t, e.dstCfgPath, e.dstDir)
			out, err := e.restore(t, archive)
			require.Error(t, err, "output:\n%s", out)
			assert.Contains(t, err.Error(), config.AuditAnchorPublicationSettingName+" "+e.dstDir+" is a directory this restore writes into")
			e.requireNothingRestored(t)
		})
	})
	t.Run("configured directory empty, archive carries the publication marker", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			e.events(t, 3)
			e.checkpoint(t)
			// The source server ran with publication on: catch-up anchor and marker.
			e.c.SetAuditAnchorPublisher(auditanchor.New(t.TempDir()))
			require.NoError(t, e.c.StartAuditAnchorPublication(context.Background()))
			archive := e.backup(t)
			empty := t.TempDir()
			configureAnchorDir(t, e.dstCfgPath, empty)
			out, err := e.restore(t, archive)
			require.Error(t, err, "output:\n%s", out)
			assert.Contains(t, err.Error(), empty+" ("+config.AuditAnchorPublicationSettingName+") holds no anchor")
			assert.Contains(t, err.Error(), "system.audit_anchor_publication_enabled")
			e.requireNothingRestored(t)
		})
	})
	t.Run("configured directory empty, no publication marker: restores", func(t *testing.T) {
		raRun(t, func(t *testing.T, e *raEnv) {
			e.events(t, 3)
			e.checkpoint(t)
			archive := e.backup(t)
			configureAnchorDir(t, e.dstCfgPath, t.TempDir())
			out, err := e.restore(t, archive)
			require.NoError(t, err, "a fresh directory for a trail that never published is not evidence; output:\n%s", out)
			assert.Contains(t, out, "no anchor in these directories authenticates")
		})
	})
}
