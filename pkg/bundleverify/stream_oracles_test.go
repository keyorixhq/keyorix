package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/streamcheck"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

func verifyParser(reg *trust.KeyRegistry) streamcheck.Parser {
	return func(r io.Reader) (string, error) {
		m, err := Verify(r, reg)
		if err != nil {
			return "", err
		}
		b, err := m.MarshalCanonical()
		if err != nil {
			return "", err
		}
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:]), nil
	}
}

var streamBundleFiles = map[string]string{
	"bin/keyorix":       "binary-bytes-0123456789",
	"crds/secrets.yaml": "apiVersion: v1\nkind: CustomResourceDefinition\n",
}

// Stream oracles on the bundle reader: the verdict must not depend on how the
// reader chunks the bytes, and a read error must never read as a verified bundle.
func TestVerify_StreamOracles(t *testing.T) {
	raw, reg, _ := signedBundle(t, streamBundleFiles, "v0.82.0", "update-2026", "v0.80.0")
	tampered := bytes.Clone(raw)
	tampered[len(tampered)/2] ^= 0x40
	for name, data := range map[string][]byte{
		"valid":     raw,
		"tampered":  tampered,
		"truncated": raw[:len(raw)/2],
		"empty":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			o := streamcheck.Options{Strict: true}
			streamcheck.CheckChunkInvariance(t, "bundleverify.Verify", data, verifyParser(reg), o)
			streamcheck.CheckMidStreamError(t, "bundleverify.Verify", data, verifyParser(reg), o)
		})
	}
}

// The producer must report a writer that fails or accepts too few bytes.
func TestWriteBundle_StreamOracles(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := srcDirWith(t, streamBundleFiles)
	m, err := BuildManifest(dir, "v0.82.0", "update-2026", "v0.80.0", time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(m, priv)
	if err != nil {
		t.Fatal(err)
	}
	streamcheck.CheckShortWrite(t, "bundleverify.WriteBundle", func(w io.Writer) error {
		return WriteBundle(w, dir, m, sig)
	}, streamcheck.Options{})
}
