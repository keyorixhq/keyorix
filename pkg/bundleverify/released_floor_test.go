package bundleverify

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

const releasedFloorKeyID = "floor-key"

// floorRegistry trusts priv for updates under releasedFloorKeyID.
func floorRegistry(t *testing.T, priv ed25519.PrivateKey) *trust.KeyRegistry {
	t.Helper()
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeUpdate, releasedFloorKeyID, priv.Public().(ed25519.PublicKey)))
	return reg
}

// floorManifestJSON returns the canonical manifest JSON for releasedAt as a generic map, so a
// case can drop or corrupt released_at before the bytes are signed.
func floorManifestJSON(t *testing.T, releasedAt time.Time) map[string]any {
	t.Helper()
	m := &Manifest{Format: ManifestFormat, Product: Product, ServerVariant: VariantStandard, Version: "v1.0.0", KeyID: releasedFloorKeyID, ReleasedAt: releasedAt}
	b, err := m.MarshalCanonical()
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(b, &doc))
	return doc
}

// floorSign signs raw manifest bytes the way Sign does (an ed25519 signature set).
func floorSign(t *testing.T, priv ed25519.PrivateKey, manifest []byte) []byte {
	t.Helper()
	sig, err := trust.MarshalSignatureSet(trust.NewEd25519Signature(releasedFloorKeyID, ed25519.Sign(priv, manifest)))
	require.NoError(t, err)
	return sig
}

// floorWriteRecord writes the on-disk manifest record with extra top-level members merged in.
func floorWriteRecord(t *testing.T, dest string, manifest, sig []byte, extra map[string]any) {
	t.Helper()
	rec := map[string]any{
		"manifest":  base64.StdEncoding.EncodeToString(manifest),
		"signature": base64.StdEncoding.EncodeToString(sig),
	}
	maps.Copy(rec, extra)
	b, err := json.Marshal(rec)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dest, manifestRecordName), b, 0o600))
}

// TestVerifiedReleasedAt: the signed released_at of the recorded import is returned only when
// the record verifies and carries a usable date. The before/equal/after cases use the rule
// of the caller (cli bundleLicenseFloor): the import raises the floor only when its
// released_at is strictly after it.
func TestVerifiedReleasedAt(t *testing.T) {
	priv := fixedTestKey()
	floor := time.Unix(1_700_000_000, 0).UTC()

	marshal := func(t *testing.T, doc map[string]any) []byte {
		t.Helper()
		b, err := json.Marshal(doc)
		require.NoError(t, err)
		return b
	}

	cases := []struct {
		name       string
		setup      func(t *testing.T, dest string) // writes the record; nil leaves dest empty
		wantOK     bool
		want       time.Time
		wantRaises bool // released.After(floor), only checked when wantOK
	}{
		{name: "no record in dest"},
		{
			name: "released_at member absent from the signed manifest",
			setup: func(t *testing.T, dest string) {
				doc := floorManifestJSON(t, floor)
				delete(doc, "released_at")
				b := marshal(t, doc)
				floorWriteRecord(t, dest, b, floorSign(t, priv, b), nil)
			},
		},
		{
			name: "released_at is the zero time",
			setup: func(t *testing.T, dest string) {
				b := marshal(t, floorManifestJSON(t, time.Time{}))
				floorWriteRecord(t, dest, b, floorSign(t, priv, b), nil)
			},
		},
		{
			name: "released_at before the floor",
			setup: func(t *testing.T, dest string) {
				b := marshal(t, floorManifestJSON(t, floor.Add(-24*time.Hour)))
				floorWriteRecord(t, dest, b, floorSign(t, priv, b), nil)
			},
			wantOK: true,
			want:   floor.Add(-24 * time.Hour),
		},
		{
			name: "released_at equal to the floor",
			setup: func(t *testing.T, dest string) {
				b := marshal(t, floorManifestJSON(t, floor))
				floorWriteRecord(t, dest, b, floorSign(t, priv, b), nil)
			},
			wantOK: true,
			want:   floor,
		},
		{
			name: "released_at after the floor",
			setup: func(t *testing.T, dest string) {
				b := marshal(t, floorManifestJSON(t, floor.Add(24*time.Hour)))
				floorWriteRecord(t, dest, b, floorSign(t, priv, b), nil)
			},
			wantOK:     true,
			want:       floor.Add(24 * time.Hour),
			wantRaises: true,
		},
		{
			name: "malformed released_at timestamp under a valid signature",
			setup: func(t *testing.T, dest string) {
				doc := floorManifestJSON(t, floor)
				doc["released_at"] = "not-a-timestamp"
				b := marshal(t, doc)
				floorWriteRecord(t, dest, b, floorSign(t, priv, b), nil)
			},
		},
		{
			name: "signed by a key the registry does not trust",
			setup: func(t *testing.T, dest string) {
				_, other, err := ed25519.GenerateKey(nil)
				require.NoError(t, err)
				b := marshal(t, floorManifestJSON(t, floor.Add(24*time.Hour)))
				floorWriteRecord(t, dest, b, floorSign(t, other, b), nil)
			},
		},
		{
			name: "manifest swapped for a later released_at, signature of the original",
			setup: func(t *testing.T, dest string) {
				orig := marshal(t, floorManifestJSON(t, floor))
				forged := marshal(t, floorManifestJSON(t, floor.Add(365*24*time.Hour)))
				floorWriteRecord(t, dest, forged, floorSign(t, priv, orig), nil)
			},
		},
		{
			name: "unverified released_at member beside the signed payload is ignored",
			setup: func(t *testing.T, dest string) {
				b := marshal(t, floorManifestJSON(t, floor))
				floorWriteRecord(t, dest, b, floorSign(t, priv, b), map[string]any{
					"released_at": floor.Add(365 * 24 * time.Hour).Format(time.RFC3339),
				})
			},
			wantOK: true,
			want:   floor, // from the verified manifest, not the record's own field
		},
		{
			name: "record is not JSON",
			setup: func(t *testing.T, dest string) {
				require.NoError(t, os.WriteFile(filepath.Join(dest, manifestRecordName), []byte("{"), 0o600))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			if tc.setup != nil {
				tc.setup(t, dest)
			}
			got, ok := VerifiedReleasedAt(dest, floorRegistry(t, priv))
			require.Equal(t, tc.wantOK, ok)
			if !tc.wantOK {
				assert.True(t, got.IsZero(), "a refused record must not return a time, got %v", got)
				return
			}
			assert.True(t, tc.want.Equal(got), "released_at = %v, want %v", got, tc.want)
			assert.Equal(t, tc.wantRaises, got.After(floor))
		})
	}
}

// TestVerifiedReleasedAt_WrittenRecord goes through the import's own record writer: the value
// read back is the released_at of the manifest it recorded. Also the empty-dest and nil-registry guards.
func TestVerifiedReleasedAt_WrittenRecord(t *testing.T) {
	priv := fixedTestKey()
	released := time.Unix(1_750_000_000, 0).UTC()
	dest := t.TempDir()
	m, err := BuildManifest(srcDirWith(t, map[string]string{"a.txt": "a"}), "v1.2.0", releasedFloorKeyID, "", released)
	require.NoError(t, err)
	b, err := m.MarshalCanonical()
	require.NoError(t, err)
	sig, err := Sign(m, priv)
	require.NoError(t, err)
	_, err = writeManifestRecord(dest, b, sig)
	require.NoError(t, err)

	got, ok := VerifiedReleasedAt(dest, floorRegistry(t, priv))
	require.True(t, ok)
	assert.True(t, released.Equal(got), "released_at = %v, want %v", got, released)

	_, ok = VerifiedReleasedAt("", floorRegistry(t, priv))
	assert.False(t, ok, "empty dest")
	_, ok = VerifiedReleasedAt(dest, nil)
	assert.False(t, ok, "nil registry")
}
