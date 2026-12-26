package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// rotationKeys are the retired and the current update key of the rotation tests.
func rotationKeys() (old, cur ed25519.PrivateKey) {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x26}, ed25519.SeedSize)),
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x27}, ed25519.SeedSize))
}

// registryOf trusts each key under its key-id for updates, without a validity end.
func registryOf(t *testing.T, keys map[string]ed25519.PrivateKey) *trust.KeyRegistry {
	t.Helper()
	reg := trust.NewRegistry()
	for id, k := range keys {
		require.NoError(t, reg.Add(trust.PurposeUpdate, id, k.Public().(ed25519.PublicKey)))
	}
	return reg
}

// importV1Under2026 imports v1.0.0 signed by update-2026 into a new dest with a binary that
// trusts only update-2026, as an installation did before the rotation.
func importV1Under2026(t *testing.T) string {
	t.Helper()
	t.Setenv(installStateDirEnvOverride, t.TempDir())
	old, _ := rotationKeys()
	dest := t.TempDir()
	v1, _ := signedBundleWithKey(t, old, map[string]string{"charts/keyorix-1.0.0.tgz": "1", "images/server.tar": "1"}, "v1.0.0", "update-2026", "")
	_, err := Import(bytes.NewReader(v1), registryOf(t, map[string]ed25519.PrivateKey{"update-2026": old}), dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	return dest
}

func v2Under2027(t *testing.T) []byte {
	t.Helper()
	_, cur := rotationKeys()
	v2, _ := signedBundleWithKey(t, cur, map[string]string{"charts/keyorix-1.1.0.tgz": "2", "images/server.tar": "2"}, "v1.1.0", "update-2027", "")
	return v2
}

// TestImportAfterRotation is T-11 (overlay TestRC2_ImportAfterRotation): v1 imported under
// update-2026, the key rotated (the binary trusts only update-2027), v2 signed by the new key.
// The import must go through and clean up after v1, and the import after it too.
func TestImportAfterRotation(t *testing.T) {
	dest := importV1Under2026(t)
	_, cur := rotationKeys()
	reg := registryOf(t, map[string]ed25519.PrivateKey{"update-2027": cur})

	res, err := Import(bytes.NewReader(v2Under2027(t)), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err, "a bundle signed by the current key must import over history signed by a retired one")
	assert.Equal(t, []string{"charts/keyorix-1.0.0.tgz"}, res.StaleRemoved)
	b, err := os.ReadFile(filepath.Join(dest, "images", "server.tar"))
	require.NoError(t, err)
	assert.Equal(t, "2", string(b))

	v3, _ := signedBundleWithKey(t, cur, map[string]string{"images/server.tar": "3"}, "v1.2.0", "update-2027", "")
	_, err = Import(bytes.NewReader(v3), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
}

// TestImportAfterRotation_PreviousRecordStillChecked: after the rotation a previous record the
// install-state record did not pin at its import is refused before anything is staged, and the
// refusal names the key-id and the way out. This holds for an edited record, a record signed by
// the retired key after the fact (a stolen retired key cannot write history), one signed by a
// key that was never trusted, and when the install-state record cannot vouch for it.
func TestImportAfterRotation_PreviousRecordStillChecked(t *testing.T) {
	old, _ := rotationKeys()
	_, never, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	recordPath := func(dest string) string { return filepath.Join(dest, manifestRecordName) }

	cases := map[string]func(t *testing.T, dest string){
		"edited record": func(t *testing.T, dest string) {
			b, rerr := os.ReadFile(recordPath(dest))
			require.NoError(t, rerr)
			var rec manifestRecord
			require.NoError(t, json.Unmarshal(b, &rec))
			mb, _ := base64.StdEncoding.DecodeString(rec.Manifest)
			edited := bytes.Replace(mb, []byte("images/server.tar"), []byte("images/other.tar"), 1)
			require.NotEqual(t, mb, edited)
			rec.Manifest = base64.StdEncoding.EncodeToString(edited)
			b, _ = json.Marshal(&rec)
			require.NoError(t, os.WriteFile(recordPath(dest), b, 0o600))
		},
		"record signed later by the retired key": func(t *testing.T, dest string) {
			writeTestManifestRecord(t, dest, old, "v1.0.0", "update-2026")
		},
		"record signed by a key that was never trusted": func(t *testing.T, dest string) {
			writeTestManifestRecord(t, dest, never, "v1.0.0", "update-2026")
		},
		"install-state record written by an older CLI": func(t *testing.T, dest string) {
			require.NoError(t, writeExternalInstallState(dest, "v1.0.0"))
		},
		"install-state record removed": func(t *testing.T, dest string) {
			p, perr := externalStatePath(dest)
			require.NoError(t, perr)
			require.NoError(t, os.Remove(p))
		},
		"install-state tracking off": func(t *testing.T, dest string) {
			t.Setenv(installStateDirEnvOverride, installStateDisabledValue)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dest := importV1Under2026(t)
			mutate(t, dest)
			_, cur := rotationKeys()
			reg := registryOf(t, map[string]ed25519.PrivateKey{"update-2027": cur})

			_, err := Import(bytes.NewReader(v2Under2027(t)), reg, dest, ImportOptions{ServerVariant: VariantStandard})
			require.ErrorIs(t, err, ErrPreviousManifest)
			assert.Contains(t, err.Error(), `key-id "update-2026"`)
			assert.Contains(t, err.Error(), "import into a new, empty --dest")
			b, rerr := os.ReadFile(filepath.Join(dest, "images", "server.tar"))
			require.NoError(t, rerr)
			assert.Equal(t, "1", string(b), "nothing may be staged")
			_, rerr = os.Stat(filepath.Join(dest, "charts", "keyorix-1.1.0.tgz"))
			assert.ErrorIs(t, rerr, os.ErrNotExist)
		})
	}
}
