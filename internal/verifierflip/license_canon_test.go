package verifierflip_test

import (
	"encoding/base64"
	"strings"
	"testing"
)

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
