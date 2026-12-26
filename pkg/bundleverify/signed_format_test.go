package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// sigSetFor renders manifest.sig holding one Ed25519 signature by keyID.
func sigSetFor(t *testing.T, keyID string, raw []byte) []byte {
	t.Helper()
	b, err := trust.MarshalSignatureSet(trust.NewEd25519Signature(keyID, raw))
	require.NoError(t, err)
	return b
}

// soleSig returns the raw signature bytes of a one-entry signature set by keyID.
func soleSig(t *testing.T, set []byte, keyID string) []byte {
	t.Helper()
	s, err := trust.ParseSignatureSet(set)
	require.NoError(t, err)
	require.Len(t, s.Signatures, 1)
	require.Equal(t, trust.AlgEd25519, s.Signatures[0].Alg)
	require.Equal(t, keyID, s.Signatures[0].KeyID)
	raw, err := base64.StdEncoding.DecodeString(s.Signatures[0].Sig)
	require.NoError(t, err)
	return raw
}

// sha256 of "x", the one component of every bundle below.
const fmtComponent = `{"path":"a","sha256":"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","size":1}`

const fmtValidManifest = `{"format":1,"product":"keyorix","server_variant":"standard","version":"v1.0.0",` +
	`"released_at":"2023-11-14T22:13:20Z","components":[` + fmtComponent + `]}`

type fmtKeys struct {
	k1, k2 ed25519.PrivateKey
	reg    *trust.KeyRegistry
}

// newFmtKeys trusts k1 and k2 for updates.
func newFmtKeys(t *testing.T) fmtKeys {
	t.Helper()
	_, k1, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, k2, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reg := trust.NewRegistry()
	require.NoError(t, reg.Add(trust.PurposeUpdate, "k1", k1.Public().(ed25519.PublicKey)))
	require.NoError(t, reg.Add(trust.PurposeUpdate, "k2", k2.Public().(ed25519.PublicKey)))
	return fmtKeys{k1: k1, k2: k2, reg: reg}
}

func fmtBundle(t *testing.T, manifest string, sigs ...trust.Signature) []byte {
	t.Helper()
	set, err := trust.MarshalSignatureSet(sigs...)
	require.NoError(t, err)
	return writeRawBundle(t, []byte(manifest), set, [][2]string{{"a", "x"}})
}

// TestVerify_ManifestFormatIsStrict: every manifest below is validly signed by a trusted
// key, so a refusal can only come from the format check. Before format 1 the manifest was
// decoded leniently and all of these verified.
func TestVerify_ManifestFormatIsStrict(t *testing.T) {
	k := newFmtKeys(t)
	sign := func(m string) []byte {
		return fmtBundle(t, m, trust.NewEd25519Signature("k1", ed25519.Sign(k.k1, []byte(m))))
	}

	m, err := Verify(bytes.NewReader(sign(fmtValidManifest)), k.reg)
	require.NoError(t, err, "the valid format-1 manifest must verify")
	assert.Equal(t, "k1", m.KeyID, "Verify reports the key-id that verified")
	assert.Equal(t, Product, m.Product)
	assert.Equal(t, VariantStandard, m.ServerVariant)

	body := strings.TrimPrefix(fmtValidManifest, `{"format":1,`)
	cases := map[string]string{
		"format 2":               `{"format":2,` + body,
		"format 0":               `{"format":0,` + body,
		"no format":              `{` + body,
		"format as string":       `{"format":"1",` + body,
		"repeated format":        `{"format":1,"format":1,` + body,
		"repeated version":       strings.Replace(fmtValidManifest, `"version":"v1.0.0"`, `"version":"v1.0.0","version":"v9.0.0"`, 1),
		"unknown field":          strings.Replace(fmtValidManifest, `"version"`, `"channel":"beta","version"`, 1),
		"old key_id field":       strings.Replace(fmtValidManifest, `"version"`, `"key_id":"k1","version"`, 1),
		"case-folded name":       strings.Replace(fmtValidManifest, `"version"`, `"Version"`, 1),
		"unknown component name": strings.Replace(fmtValidManifest, `"size":1}`, `"size":1,"mode":"0755"}`, 1),
		"trailing data":          fmtValidManifest + `{}`,
		"other product":          strings.Replace(fmtValidManifest, `"product":"keyorix"`, `"product":"other"`, 1),
		"no product":             strings.Replace(fmtValidManifest, `"product":"keyorix",`, ``, 1),
		"unknown server variant": strings.Replace(fmtValidManifest, `"server_variant":"standard"`, `"server_variant":"fips"`, 1),
		"no server variant":      strings.Replace(fmtValidManifest, `"server_variant":"standard",`, ``, 1),
	}
	for name, manifest := range cases {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, fmtValidManifest, manifest, "the case must change the manifest")
			_, err := Verify(bytes.NewReader(sign(manifest)), k.reg)
			require.ErrorIs(t, err, ErrManifestFormat)
		})
	}
}

// TestVerify_SignatureSetPolicy pins what a verifier does with more than one signature.
func TestVerify_SignatureSetPolicy(t *testing.T) {
	k := newFmtKeys(t)
	msg := []byte(fmtValidManifest)
	_, untrusted, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	good := trust.NewEd25519Signature("k1", ed25519.Sign(k.k1, msg))
	other := trust.NewEd25519Signature("k9", ed25519.Sign(untrusted, msg))
	badTrusted := trust.NewEd25519Signature("k2", ed25519.Sign(untrusted, msg))
	unknownAlg := trust.Signature{Alg: "ml-dsa-65", KeyID: "k2", Sig: good.Sig}

	t.Run("trusted plus untrusted verifies", func(t *testing.T) {
		m, err := Verify(bytes.NewReader(fmtBundle(t, fmtValidManifest, other, good)), k.reg)
		require.NoError(t, err)
		assert.Equal(t, "k1", m.KeyID)
	})
	t.Run("both trusted verifies with the first", func(t *testing.T) {
		second := trust.NewEd25519Signature("k2", ed25519.Sign(k.k2, msg))
		m, err := Verify(bytes.NewReader(fmtBundle(t, fmtValidManifest, second, good)), k.reg)
		require.NoError(t, err)
		assert.Equal(t, "k2", m.KeyID)
	})
	t.Run("unknown algorithm beside a valid signature is refused", func(t *testing.T) {
		_, err := Verify(bytes.NewReader(fmtBundle(t, fmtValidManifest, good, unknownAlg)), k.reg)
		require.ErrorIs(t, err, trust.ErrUnknownAlgorithm)
	})
	t.Run("bad signature by a trusted key beside a valid one is refused", func(t *testing.T) {
		_, err := Verify(bytes.NewReader(fmtBundle(t, fmtValidManifest, good, badTrusted)), k.reg)
		require.ErrorIs(t, err, trust.ErrBadSignature)
	})
	t.Run("only untrusted signatures are refused", func(t *testing.T) {
		_, err := Verify(bytes.NewReader(fmtBundle(t, fmtValidManifest, other)), k.reg)
		require.ErrorIs(t, err, trust.ErrUnknownKey)
	})
	t.Run("a key-id named twice is refused", func(t *testing.T) {
		_, err := Verify(bytes.NewReader(fmtBundle(t, fmtValidManifest, good, good)), k.reg)
		require.ErrorIs(t, err, trust.ErrBadSignatureSet)
	})
	t.Run("more than MaxSignatures is refused", func(t *testing.T) {
		sigs := []trust.Signature{good}
		for i := range trust.MaxSignatures {
			sigs = append(sigs, trust.NewEd25519Signature("extra-"+string(rune('a'+i)), ed25519.Sign(untrusted, msg)))
		}
		_, err := Verify(bytes.NewReader(fmtBundle(t, fmtValidManifest, sigs...)), k.reg)
		require.ErrorIs(t, err, trust.ErrBadSignatureSet)
	})
	t.Run("a bare signature (the pre-format manifest.sig) is refused", func(t *testing.T) {
		raw := writeRawBundle(t, msg, ed25519.Sign(k.k1, msg), [][2]string{{"a", "x"}})
		_, err := Verify(bytes.NewReader(raw), k.reg)
		require.ErrorIs(t, err, trust.ErrBadSignatureSet)
	})
}

// TestImport_ServerVariantMustMatch: the import names the server it is for and a bundle
// for the other variant stages nothing.
func TestImport_ServerVariantMustMatch(t *testing.T) {
	raw, reg, priv := signedBundle(t, map[string]string{"a.bin": "x"}, "v1.0.0", "k", "")

	for _, variant := range []string{"", "Standard", "fips"} {
		_, err := Import(bytes.NewReader(raw), reg, filepath.Join(t.TempDir(), "d"), ImportOptions{ServerVariant: variant})
		require.ErrorIs(t, err, ErrWrongServerVariant, "variant %q", variant)
	}

	dest := filepath.Join(t.TempDir(), "d")
	_, err := Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantAirgap})
	require.ErrorIs(t, err, ErrWrongServerVariant)
	_, statErr := os.Stat(filepath.Join(dest, "a.bin"))
	assert.ErrorIs(t, statErr, os.ErrNotExist, "nothing may be staged")

	res, err := Import(bytes.NewReader(raw), reg, dest, ImportOptions{ServerVariant: VariantStandard})
	require.NoError(t, err)
	m := res.Manifest
	assert.Equal(t, VariantStandard, m.ServerVariant)

	dir := srcDirWith(t, map[string]string{"a.bin": "y"})
	am, err := BuildManifest(dir, "v1.1.0", "k", "", m.ReleasedAt)
	require.NoError(t, err)
	am.ServerVariant = VariantAirgap
	sig, err := Sign(am, priv)
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, WriteBundle(&buf, dir, am, sig))
	_, err = Import(bytes.NewReader(buf.Bytes()), reg, filepath.Join(t.TempDir(), "d"), ImportOptions{ServerVariant: VariantStandard})
	require.ErrorIs(t, err, ErrWrongServerVariant)
	_, err = Import(bytes.NewReader(buf.Bytes()), reg, filepath.Join(t.TempDir(), "d"), ImportOptions{ServerVariant: VariantAirgap})
	require.NoError(t, err)
}
