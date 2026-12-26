package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// TestImportAfterKeyExpiry: once update-2026 is past its validity end, a NEW bundle signed by
// it is refused (ErrKeyExpired, nothing staged), while the history it signed still lets a
// bundle signed by the current key import, and the import reports which key it accepted the
// history for and why.
func TestImportAfterKeyExpiry(t *testing.T) {
	dest := importV1Under2026(t)
	old, cur := rotationKeys()
	reg := trust.NewRegistry()
	require.NoError(t, reg.AddValidUntil(trust.PurposeUpdate, "update-2026", old.Public().(ed25519.PublicKey), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)))
	require.NoError(t, reg.Add(trust.PurposeUpdate, "update-2027", cur.Public().(ed25519.PublicKey)))

	late, _ := signedBundleWithKey(t, old, map[string]string{"images/server.tar": "x"}, "v1.1.0", "update-2026", "")
	_, err := Import(bytes.NewReader(late), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.ErrorIs(t, err, trust.ErrKeyExpired, "an expired key must still refuse a new bundle")
	b, err := os.ReadFile(filepath.Join(dest, "images", "server.tar"))
	require.NoError(t, err)
	require.Equal(t, "1", string(b))

	res, err := Import(bytes.NewReader(v2Under2027(t)), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	assert.Contains(t, res.PreviousKeyRetired, "key-id update-2026")
	assert.Contains(t, res.PreviousKeyRetired, "trusted until the end of 2020-01-01")
	assert.Contains(t, res.PreviousKeyRetired, "when v1.0.0 was imported on ")
}

// TestImportAfterRotation_ResultNamesRetiredKey: the rotation case of TestImportAfterRotation
// reports the retired key-id; an import whose previous key is still trusted reports nothing.
func TestImportAfterRotation_ResultNamesRetiredKey(t *testing.T) {
	dest := importV1Under2026(t)
	old, cur := rotationKeys()
	both := registryOf(t, map[string]ed25519.PrivateKey{"update-2026": old, "update-2027": cur})
	v15, _ := signedBundleWithKey(t, cur, map[string]string{"images/server.tar": "15"}, "v1.0.5", "update-2027", "")
	res, err := Import(bytes.NewReader(v15), both, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	assert.Empty(t, res.PreviousKeyRetired, "the previous key is still trusted")

	dest = importV1Under2026(t)
	res, err = Import(bytes.NewReader(v2Under2027(t)), registryOf(t, map[string]ed25519.PrivateKey{"update-2027": cur}), dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	assert.Contains(t, res.PreviousKeyRetired, "key-id update-2026, which this binary no longer trusts")
}

// TestImportAfterRotation_RefusalIsKeyNotTrusted: an unpinned record under a retired key is
// ErrPreviousKeyNotTrusted (and ErrPreviousManifest); an edited record under a key that is
// still trusted stays a plain signature failure, never routed to the install-state record.
func TestImportAfterRotation_RefusalIsKeyNotTrusted(t *testing.T) {
	old, cur := rotationKeys()

	dest := importV1Under2026(t)
	require.NoError(t, writeExternalInstallState(dest, "v1.0.0"))
	_, err := Import(bytes.NewReader(v2Under2027(t)), registryOf(t, map[string]ed25519.PrivateKey{"update-2027": cur}), dest, ImportOptions{ServerVariant: VariantStandard})
	require.ErrorIs(t, err, ErrPreviousManifest)
	require.ErrorIs(t, err, ErrPreviousKeyNotTrusted)
	require.ErrorIs(t, err, trust.ErrUnknownKey)
	assert.Contains(t, err.Error(), "written by an older CLI")
	assert.Contains(t, err.Error(), "released 2023-11-14")

	dest = importV1Under2026(t)
	_, never, gerr := ed25519.GenerateKey(nil)
	require.NoError(t, gerr)
	writeTestManifestRecord(t, dest, never, "v1.0.0", "update-2026")
	_, err = Import(bytes.NewReader(v2Under2027(t)), registryOf(t, map[string]ed25519.PrivateKey{"update-2026": old, "update-2027": cur}), dest, ImportOptions{ServerVariant: VariantStandard})
	require.ErrorIs(t, err, ErrPreviousManifest)
	require.ErrorIs(t, err, trust.ErrBadSignature)
	assert.NotErrorIs(t, err, ErrPreviousKeyNotTrusted)
}

// TestImport_InstallStatePinsManifestRecord: a committed import pins its manifest record in the
// external install-state record: the SHA-256 of the record file, the key-id and the time.
func TestImport_InstallStatePinsManifestRecord(t *testing.T) {
	dest := importV1Under2026(t)
	p, err := externalStatePath(dest)
	require.NoError(t, err)
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	var ext externalStateRecord
	require.NoError(t, json.Unmarshal(b, &ext))
	recBytes, err := os.ReadFile(filepath.Join(dest, manifestRecordName))
	require.NoError(t, err)
	assert.Equal(t, recordSHA256(recBytes), ext.RecordSHA256)
	assert.Equal(t, "update-2026", ext.KeyID)
	assert.Equal(t, "v1.0.0", ext.Version)
	at, err := time.Parse(time.RFC3339, ext.ImportedAt)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), at, time.Hour)
}
