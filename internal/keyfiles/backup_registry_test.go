package keyfiles

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func specPaths(t *testing.T, enc *config.EncryptionConfig, dir string, backup bool) []string {
	t.Helper()
	f := Registry
	if backup {
		f = BackupRegistry
	}
	specs, err := f(enc, dir)
	require.NoError(t, err)
	out := make([]string, len(specs))
	for i, s := range specs {
		out[i] = s.Path
	}
	return out
}

// BackupRegistry is Registry minus exactly the Shamir share files, for every
// provider type and for shares on the primary provider and on a fallback, in
// Registry's order (FABLE-INFOSEC-CLAIMS-1 D-A). Registry itself keeps the
// shares: permission checks and boot still need them.
func TestBackupRegistry_IsRegistryWithoutShamirShares(t *testing.T) {
	dir := t.TempDir()
	in := func(n string) string { return filepath.Join(dir, n) }
	shares := []string{in("s0"), in("s1"), in("s2")}
	cases := map[string]config.KeyProviderConfig{
		"password":          {Type: "password"},
		"file":              {Type: "file", FilePath: in("kek.raw")},
		"env":               {Type: "env", EnvVar: "K"},
		"exec":              {Type: "exec", ExecCommand: []string{"true"}},
		"shamir":            {Type: "shamir", ShamirShareFiles: shares},
		"shamir fallback":   {Type: "tpm", WrappedKeyPath: in("kek.tpm"), Fallbacks: []config.KeyProviderConfig{{Type: "shamir", ShamirShareFiles: shares}}},
		"shamir then kms":   {Type: "shamir", ShamirShareFiles: shares[:2], Fallbacks: []config.KeyProviderConfig{{Type: "aws-kms", WrappedKeyPath: in("kek.kms")}}},
		"files, not shamir": {Type: "password", ShamirShareFiles: shares},
	}
	for _, p := range []string{"tpm", "aws-kms", "gcp-kms", "azure-kms"} {
		cases[p] = config.KeyProviderConfig{Type: p, WrappedKeyPath: in("kek." + p)}
	}
	for name, kp := range cases {
		t.Run(name, func(t *testing.T) {
			enc := &config.EncryptionConfig{Enabled: true, DEKPath: in("dek.key"), SaltPath: in("kek.salt"), KeyProvider: kp}
			all := specPaths(t, enc, dir, false)
			backup := specPaths(t, enc, dir, true)
			sharePaths, err := ShamirSharePaths(enc, dir)
			require.NoError(t, err)
			var want []string
			for _, p := range all {
				if !slices.Contains(sharePaths, p) {
					want = append(want, p)
				}
			}
			assert.Equal(t, want, backup)
			for _, s := range shares {
				assert.NotContains(t, backup, s, "a Shamir share is in the backup set")
			}
			isShamir := kp.Type == "shamir" || (len(kp.Fallbacks) > 0 && kp.Fallbacks[0].Type == "shamir")
			if isShamir {
				assert.NotEmpty(t, sharePaths)
				for _, s := range sharePaths {
					assert.Contains(t, all, s, "Registry must keep the shares for permission checks and boot")
				}
			} else {
				assert.Empty(t, sharePaths, "only a shamir provider's share files count")
			}
			assert.Contains(t, backup, in("dek.key"))
		})
	}
}

// ShamirSharePaths resolves relative shares under baseDir like Registry,
// deduplicates a share named by the primary and a fallback, skips empty
// entries, and rejects a ".." path like SafePath.
func TestShamirSharePaths_ResolveDedupeReject(t *testing.T) {
	enc := &config.EncryptionConfig{KeyProvider: config.KeyProviderConfig{Type: "shamir", ShamirShareFiles: []string{"a", "", "/abs/b"},
		Fallbacks: []config.KeyProviderConfig{{Type: "shamir", ShamirShareFiles: []string{"/abs/b", "c"}}}}}
	got, err := ShamirSharePaths(enc, "/base")
	require.NoError(t, err)
	assert.Equal(t, []string{"/base/a", "/abs/b", "/base/c"}, got)

	enc.KeyProvider.ShamirShareFiles = []string{"../escape"}
	_, err = ShamirSharePaths(enc, "/base")
	require.Error(t, err)

	got, err = ShamirSharePaths(nil, "/base")
	require.NoError(t, err)
	assert.Nil(t, got)
}
