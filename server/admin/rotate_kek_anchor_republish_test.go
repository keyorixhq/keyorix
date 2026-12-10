package admin

// ADR-127 §5.5 (step 5) and 127-C11: `admin encryption rotate-kek` changes the
// KEK-derived checkpoint key, so the anchors already in
// audit.anchor_publication.dir no longer authenticate online. The command
// publishes the checkpoint the key transition signs under the new key; when
// that publication fails, `admin validate` says so until an anchor of the
// newest checkpoint is in the directory. Driven through the real commands on
// a real encrypted source, on SQLite and on PostgreSQL (KEYORIX_TEST_PG_DSN).
//
// Not t.Parallel(): package-level cobra flag vars and chdir (raEnv).

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const rotateAnchorNewPassphrase = "rotate-kek-anchor-new-passphrase"

// rotateKEKWithAnchorDir certifies 10 events, publishes their anchor under the
// old key into dir when it is a directory, configures dir as the source's
// audit.anchor_publication.dir and runs the real rotate-kek. It returns the
// command's output.
func (e *raEnv) rotateKEKWithAnchorDir(t *testing.T, dir string) string {
	t.Helper()
	e.events(t, 10)
	cp := e.checkpoint(t)
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		e.anchor(t, cp, dir, "anchor-old-epoch.json")
	}
	configureAnchorDir(t, e.srcCfgPath, dir)

	chdirTest(t, e.srcDir)
	configPathFlag = e.srcCfgPath
	setBoolFlag(t, &encRotateKEKConfirm, true)
	t.Setenv(encryptionops.NewMasterPassphraseEnvVar, rotateAnchorNewPassphrase)
	out, err := captureStdout(t, func() error { return runEncRotateKEK(encRotateKEKCmd, nil) })
	require.NoError(t, err, "rotate-kek output:\n%s", out)
	return out
}

// newKeyCore is a server process on the rotated key: the core over the
// source's database keyed with the checkpoint key the new passphrase derives.
func (e *raEnv) newKeyCore(t *testing.T) (*core.KeyorixCore, []byte) {
	t.Helper()
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, e.srcDir)
	require.NoError(t, svc.Initialize(rotateAnchorNewPassphrase))
	key, kid, ok := svc.AuditCheckpointKey()
	svc.Shutdown()
	require.True(t, ok)
	c := core.NewKeyorixCore(e.st)
	c.SetAuditCheckpointKey(key, kid)
	return c, key
}

func (e *raEnv) latestCheckpoint(t *testing.T) *models.AuditCheckpoint {
	t.Helper()
	cp, err := e.st.LatestAuditCheckpoint(context.Background())
	require.NoError(t, err)
	require.NotNil(t, cp)
	return cp
}

func runValidateOutput(t *testing.T, cfgPath string) string {
	t.Helper()
	setBoolFlag(t, &postureFlag, false)
	configPathFlag = cfgPath
	out, err := captureStdout(t, func() error { return runAdminValidate(validateCmd, nil) })
	require.NoError(t, err, "validate output:\n%s", out)
	return out
}

// A good directory: rotate-kek publishes the checkpoint signed under the new
// key, the file authenticates under that key, and validate has nothing to say.
func TestRotateKEK_GoodAnchorDir_RepublishesUnderNewKey(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		dir := t.TempDir()
		out := e.rotateKEKWithAnchorDir(t, dir)
		assert.Contains(t, out, "Published the checkpoint signed under the new key to "+dir)

		cp := e.latestCheckpoint(t)
		_, newKey := e.newKeyCore(t)
		files, err := auditanchor.New(dir).ReadAuditAnchors(context.Background())
		require.NoError(t, err)
		var underNewKey int
		for _, f := range files {
			if f.Anchor == nil || f.Anchor.KeyVersion != cp.KeyVersion {
				continue
			}
			underNewKey++
			assert.Equal(t, cp.HeadID, f.Anchor.HeadID)
			assert.True(t, auditverify.CheckpointSignatureValid(&auditverify.Checkpoint{ChainedEvents: f.Anchor.ChainedEvents,
				HeadID: uint64(f.Anchor.HeadID), HeadHash: f.Anchor.HeadHash, KeyVersion: f.Anchor.KeyVersion, Signature: f.Anchor.Signature}, newKey),
				"the republished anchor %s authenticates under the new checkpoint key", f.Path)
		}
		assert.Equal(t, 1, underNewKey, "one anchor of the new key epoch, beside the old-epoch one; files: %d", len(files))
		assert.Len(t, files, 2)

		assert.NotContains(t, runValidateOutput(t, e.srcCfgPath), "is not published in")
	})
}

// A failing directory (its parent is a regular file, so it cannot be created,
// as root too): rotate-kek completes, warns, and validate names the newest
// checkpoint as unpublished once the directory is usable again, until a
// server start on the new key publishes it.
func TestRotateKEK_FailingAnchorDir_ValidateReportsUnpublished(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		block := filepath.Join(t.TempDir(), "not-a-dir")
		require.NoError(t, os.WriteFile(block, []byte("x"), 0o600))
		dir := filepath.Join(block, "anchors")
		out := e.rotateKEKWithAnchorDir(t, dir)
		assert.Contains(t, out, "WARNING: the checkpoint signed under the new key was NOT published to "+dir)
		assert.Contains(t, out, "KEK rotation complete.", "the key change itself is not undone")

		// The operator repairs the mount; the missed publication stays missed.
		require.NoError(t, os.Remove(block))
		require.NoError(t, os.MkdirAll(dir, 0o700))
		cp := e.latestCheckpoint(t)
		v := runValidateOutput(t, e.srcCfgPath)
		assert.Contains(t, v, "WARNING: the newest audit checkpoint #")
		assert.Contains(t, v, "is not published in "+dir)
		assert.Contains(t, v, "key version "+cp.KeyVersion)

		c, _ := e.newKeyCore(t)
		c.SetAuditAnchorPublisher(auditanchor.New(dir))
		require.NoError(t, c.StartAuditAnchorPublication(context.Background()))
		assert.NotContains(t, runValidateOutput(t, e.srcCfgPath), "is not published in", "the start published the newest checkpoint")
	})
}

// migrate-provider changes the checkpoint key the same way and publishes
// through the same key-transition completion.
func TestMigrateProvider_GoodAnchorDir_RepublishesUnderNewKey(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		dir := t.TempDir()
		e.events(t, 10)
		e.anchor(t, e.checkpoint(t), dir, "anchor-old-epoch.json")
		configureAnchorDir(t, e.srcCfgPath, dir)

		chdirTest(t, e.srcDir)
		configPathFlag = e.srcCfgPath
		prepareMigrateProviderToFile(t, t.TempDir())
		out, err := captureStdout(t, func() error { return runEncMigrateProvider(encMigrateProviderCmd, nil) })
		require.NoError(t, err, "migrate-provider output:\n%s", out)
		assert.Contains(t, out, "Published the checkpoint signed under the new key to "+dir)

		cp := e.latestCheckpoint(t)
		published, err := auditanchor.New(dir).AnchorPublished(context.Background(), ports.AuditAnchor{ChainedEvents: cp.ChainedEvents,
			HeadID: cp.HeadID, HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion, Signature: cp.Signature, AnchorToken: cp.AnchorToken, AnchorProvider: cp.AnchorProvider})
		require.NoError(t, err)
		assert.True(t, published, "the newest checkpoint #%d (key version %s) is in the directory", cp.ID, cp.KeyVersion)
	})
}
