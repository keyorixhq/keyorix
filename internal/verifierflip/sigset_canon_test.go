package verifierflip_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
)

// repackBundle rewrites a gzip+tar bundle with respell applied to its
// manifest.sig entry, keeping every other entry and the entry order.
func repackBundle(t *testing.T, art []byte, respell func([]byte) []byte) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(art))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var out bytes.Buffer
	gw := gzip.NewWriter(&out)
	tw := tar.NewWriter(gw)
	found := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if h.Name == "manifest.sig" {
			body = respell(body)
			found = true
		}
		hdr := *h
		hdr.Size = int64(len(body))
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatal("fixture bundle has no manifest.sig")
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestBundleCanon_SignatureSetSpelling is the update-bundle twin of the licence
// test below: manifest.sig is a JSON signature set, so whitespace around it is
// the same bundle, while a changed key-id is not.
func TestBundleCanon_SignatureSetSpelling(t *testing.T) {
	tg := bundleTarget(t)
	want := tg.Canon(tg.Artifact)
	for name, respell := range map[string]func([]byte) []byte{
		"trailing newline": func(b []byte) []byte { return append(append([]byte(nil), b...), '\n') },
		"leading space":    func(b []byte) []byte { return append([]byte{' '}, b...) },
	} {
		v := repackBundle(t, tg.Artifact, respell)
		if !tg.Verify(v) {
			t.Fatalf("%s: verifier no longer accepts this spelling; the premise of the Canon test is gone", name)
		}
		if tg.Canon(v) != want {
			t.Errorf("%s: Canon calls an accepted respelling of the signature set a different bundle", name)
		}
	}
	// The other direction (a changed key-id, algorithm or signature stays a
	// different Canon) is pinned on the shared normaliser by the licence test:
	// the verifier refuses such a bundle and Canon only runs on accepted ones.
}

// TestLicenseTokenCanon_SignatureSetSpelling pins the shape the mutation-chain
// fuzzer hit once the license token carried a JSON signature set: the verifier
// accepts the set with insignificant whitespace around it, so the Canon must not
// call that a different token. It also pins the other side: a changed signature
// value or key-id is still a different Canon.
func TestLicenseTokenCanon_SignatureSetSpelling(t *testing.T) {
	tg := licenseTarget(t)
	tok := string(tg.Artifact)
	p, sg, ok := strings.Cut(tok, ".")
	if !ok {
		t.Fatal("fixture token has no separator")
	}
	set, err := base64.RawURLEncoding.DecodeString(sg)
	if err != nil {
		t.Fatal(err)
	}
	respell := func(b []byte) string {
		return p + "." + base64.RawURLEncoding.EncodeToString(b)
	}

	same := map[string]string{
		"trailing space":    respell(append(append([]byte(nil), set...), ' ')),
		"trailing newline":  respell(append(append([]byte(nil), set...), '\n')),
		"leading tab":       respell(append([]byte{'\t'}, set...)),
		"space after colon": respell([]byte(strings.Replace(string(set), `":`, `": `, 1))),
	}
	for name, v := range same {
		if !tg.Verify([]byte(v)) {
			t.Fatalf("%s: verifier no longer accepts this spelling; the premise of the Canon test is gone", name)
		}
		if tg.Canon([]byte(v)) != tg.Canon(tg.Artifact) {
			t.Errorf("%s: Canon calls an accepted respelling of the signature set a different token", name)
		}
	}

	differ := map[string]string{
		"key-id changed":  respell([]byte(strings.Replace(string(set), `"lic-1"`, `"lic-2"`, 1))),
		"alg changed":     respell([]byte(strings.Replace(string(set), `"ed25519"`, `"ed25518"`, 1))),
		"payload changed": strings.Replace(tok, p[:2], "AA", 1),
	}
	for name, v := range differ {
		if v == tok {
			t.Fatalf("%s: the variant did not change the token; fix the test", name)
		}
		if tg.Canon([]byte(v)) == tg.Canon(tg.Artifact) {
			t.Errorf("%s: Canon hides a real change", name)
		}
	}
}
