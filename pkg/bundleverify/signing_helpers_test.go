package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// fixedTestKey is one deterministic update signing key, so successive imports in a test
// verify against the same registry, as they do with a real CLI's embedded keys.
func fixedTestKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize))
}

// signedBundleWithKey is signedBundle with a caller-chosen key and a registry trusting it.
func signedBundleWithKey(t *testing.T, priv ed25519.PrivateKey, files map[string]string, version, keyID, minFrom string) ([]byte, *trust.KeyRegistry) {
	t.Helper()
	return signedBundleAt(t, priv, files, version, keyID, minFrom, time.Unix(1_700_000_000, 0))
}

func signedBundleAt(t *testing.T, priv ed25519.PrivateKey, files map[string]string, version, keyID, minFrom string, releasedAt time.Time) ([]byte, *trust.KeyRegistry) {
	t.Helper()
	dir := srcDirWith(t, files)
	m, err := BuildManifest(dir, version, keyID, minFrom, releasedAt)
	require.NoError(t, err)
	sig, err := Sign(m, priv)
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, WriteBundle(&buf, dir, m, sig))
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeUpdate, keyID, priv.Public().(ed25519.PublicKey)))
	return buf.Bytes(), reg
}
