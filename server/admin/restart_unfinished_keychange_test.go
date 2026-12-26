package admin

// ADR-134 §10.2 row 20 on SQLite and PostgreSQL: the real rotate-kek and
// migrate-provider refuse while a segment restart is unfinished
// (raEnv.unfinishedRestart), before any key file is written: dek.key, kek.salt
// and the config are unchanged, the old passphrase still opens the install,
// and the restart can still be resumed under the old key.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
)

// keyFiles snapshots the files a KEK change rewrites.
func (e *raEnv) keyFiles(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, name := range []string{"dek.key", "kek.salt", filepath.Base(e.srcCfgPath)} {
		b, err := os.ReadFile(filepath.Join(e.srcDir, name))
		require.NoError(t, err)
		out[name] = b
	}
	return out
}

// requireOldKeyIntact: the key files are byte-for-byte unchanged and the old
// passphrase still derives the checkpoint key the restart was signed under.
func (e *raEnv) requireOldKeyIntact(t *testing.T, before map[string][]byte) {
	t.Helper()
	assert.Equal(t, before, e.keyFiles(t), "no key file or config was rewritten")
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, e.srcDir)
	require.NoError(t, svc.Initialize(raPassphrase), "the old passphrase still opens the install")
	key, _, ok := svc.AuditCheckpointKey()
	svc.Shutdown()
	require.True(t, ok)
	assert.Equal(t, e.ckptKey, key, "the checkpoint key is unchanged")
}

func TestRotateKEK_WhileRestartUnfinished_Refused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		digest := e.unfinishedRestart(t)
		before := e.keyFiles(t)

		chdirTest(t, e.srcDir)
		configPathFlag = e.srcCfgPath
		setBoolFlag(t, &encRotateKEKConfirm, true)
		t.Setenv(encryptionops.NewMasterPassphraseEnvVar, rotateAnchorNewPassphrase)
		_, err := captureStdout(t, func() error { return runEncRotateKEK(encRotateKEKCmd, nil) })
		requireRestartUnfinishedRefusal(t, err, digest)
		e.requireOldKeyIntact(t, before)

		e.resumeRestart(t, digest)
		out, err := captureStdout(t, func() error { return runEncRotateKEK(encRotateKEKCmd, nil) })
		require.NoError(t, err, "after --resume-seal rotate-kek runs:\n%s", out)
		assert.NotEqual(t, before["dek.key"], e.keyFiles(t)["dek.key"], "the DEK was rewrapped")
	})
}

func TestMigrateProvider_WhileRestartUnfinished_Refused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		digest := e.unfinishedRestart(t)
		before := e.keyFiles(t)

		chdirTest(t, e.srcDir)
		configPathFlag = e.srcCfgPath
		prepareMigrateProviderToFile(t, t.TempDir())
		out, err := captureStdout(t, func() error { return runEncMigrateProvider(encMigrateProviderCmd, nil) })
		requireRestartUnfinishedRefusal(t, err, digest)
		e.requireOldKeyIntact(t, before)
		backups, globErr := filepath.Glob(filepath.Join(e.srcDir, "*.bak*"))
		require.NoError(t, globErr)
		assert.Empty(t, backups, "the refused migration left no backup behind:\n%s", out)

		e.resumeRestart(t, digest)
		out, err = captureStdout(t, func() error { return runEncMigrateProvider(encMigrateProviderCmd, nil) })
		require.NoError(t, err, "after --resume-seal migrate-provider runs:\n%s", out)
	})
}
