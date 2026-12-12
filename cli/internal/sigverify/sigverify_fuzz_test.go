package sigverify

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// FuzzVerifyDigest feeds arbitrary bytes, as the bundle or as the trusted root (both
// untrusted: the bundle comes with the download, the root is carried across by hand), to
// the verifier, paired with the real cosign v3.0.6 bundle or the public-good root from
// testdata. It must never panic, every refusal must be a typed *Error, and an acceptance
// must report exactly the required identity and issuer over the digest it was given.
// The inputs are fixed files, not sigtest fixtures: those use fresh random keys in every
// fuzz worker, so the same input would not mean the same thing in each worker.
func FuzzVerifyDigest(f *testing.F) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		return b
	}
	bundle := read("cosign-v3.0.6-darwin-amd64.sigstore.json")
	root := read("public-good-trusted-root.json")
	var digest [32]byte
	if _, err := hex.Decode(digest[:], []byte("4c3e7af8372d3ca3296e62fa56f23fcbb5721cc6ac1827900d398f110d7cd280")); err != nil {
		f.Fatal(err)
	}
	pol := Policy{Identity: "keyless@projectsigstore.iam.gserviceaccount.com", Issuer: "https://accounts.google.com"}
	f.Add(bundle, true)
	f.Add(root, false)

	f.Fuzz(func(t *testing.T, in []byte, asBundle bool) {
		b, r := in, root
		if !asBundle {
			b, r = bundle, in
		}
		res, err := VerifyDigest(digest, b, r, pol)
		if err != nil {
			if _, ok := errors.AsType[*Error](err); !ok {
				t.Fatalf("untyped refusal: %v", err)
			}
			return
		}
		if res.Identity != pol.Identity || res.Issuer != pol.Issuer || res.Digest != digest {
			t.Fatalf("accepted with result %+v", res)
		}
	})
}
