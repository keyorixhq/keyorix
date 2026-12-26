package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// wireManifestSig returns manifest.sig for the exact manifest bytes msg in the shape this
// package's own Sign writes: the format-1 signature set, or the bare 64-byte signature of
// the pre-format code. legacy reports the second, whose manifest names its key in key_id.
// Only the public API is used, so the test below also runs against the pre-format package.
func wireManifestSig(t *testing.T, priv ed25519.PrivateKey, keyID string, msg []byte) (sig []byte, legacy bool) {
	t.Helper()
	probe, err := Sign(&Manifest{KeyID: keyID, Version: "v0.0.1"}, priv)
	require.NoError(t, err)
	raw := ed25519.Sign(priv, msg)
	if len(probe) == ed25519.SignatureSize {
		return raw, true
	}
	return fmt.Appendf(nil, `{"format":1,"signatures":[{"alg":"ed25519","key_id":%q,"sig":%q}]}`,
		keyID, base64.StdEncoding.EncodeToString(raw)), false
}

// TestVerify_StrictManifestOnTheWire: a validly signed manifest with an unknown format, an
// unknown field, a repeated field, a case-folded name, trailing data or another product is
// refused. Before format 1 the manifest was decoded leniently and every case verified.
func TestVerify_StrictManifestOnTheWire(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeUpdate, "k1", pub))
	_, legacy := wireManifestSig(t, priv, "k1", nil)
	head := `{"format":1,"product":"keyorix","server_variant":"standard",`
	if legacy {
		head += `"key_id":"k1",`
	}
	valid := head + `"version":"v1.0.0","released_at":"2023-11-14T22:13:20Z","components":[` +
		`{"path":"a","sha256":"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","size":1}]}`
	verify := func(manifest string) error {
		sig, _ := wireManifestSig(t, priv, "k1", []byte(manifest))
		_, err := Verify(bytes.NewReader(writeRawBundle(t, []byte(manifest), sig, [][2]string{{"a", "x"}})), reg)
		return err
	}
	require.NoError(t, verify(valid))

	cases := map[string]string{
		"format 2":         strings.Replace(valid, `"format":1`, `"format":2`, 1),
		"unknown field":    strings.Replace(valid, `"version"`, `"channel":"beta","version"`, 1),
		"repeated version": strings.Replace(valid, `"version":"v1.0.0"`, `"version":"v1.0.0","version":"v9.0.0"`, 1),
		"case-folded name": strings.Replace(valid, `"version"`, `"VERSION"`, 1),
		"trailing data":    valid + ` {}`,
		"other product":    strings.Replace(valid, `"product":"keyorix"`, `"product":"other"`, 1),
	}
	for name, manifest := range cases {
		t.Run(name, func(t *testing.T) {
			require.Error(t, verify(manifest), "a validly signed but malformed manifest verified")
		})
	}
}
