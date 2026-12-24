package main

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const synthMod = "example.test/cbomsynth"

// The fixture module has its own "inventory" package declaring SHA-256 and
// AES-GCM. app/ uses a declared hash (sha256), an undeclared one (sha512), a
// weak one that is allowlisted (md5), a weak one that is not (sha1), an RSA
// key below 2048 bits, and a TLS 1.0 floor.
func synthFiles(planted bool) map[string]string {
	app := `package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
)

func Declared(b []byte) [32]byte { return sha256.Sum256(b) }

func Sealer(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func Allowed(b []byte) [16]byte { return md5.Sum(b) }

func Cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }

var _ = rand.Reader
var _ = rsa.PSSSaltLengthAuto
`
	if planted {
		app += `
func Undeclared(b []byte) [64]byte { return sha512.Sum512(b) }

func Weak(b []byte) [20]byte { return sha1.Sum(b) }

func SmallKey() { _, _ = rsa.GenerateKey(rand.Reader, 1024) }

func Old() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS10} }

func Legacy(p *dsa.Parameters) error { return dsa.GenerateParameters(p, rand.Reader, dsa.L2048N256) }

func OldHashes() []crypto.Hash { return []crypto.Hash{crypto.MD4, crypto.RIPEMD160} }

func SmallCurve() elliptic.Curve { return elliptic.P224() }

func PemCipher() x509.PEMCipher { return x509.PEMCipherDES }
`
		app = strings.Replace(app, `"crypto/aes"`, "\"crypto\"\n\t\"crypto/aes\"\n\t\"crypto/elliptic\"\n\t\"crypto/x509\"", 1)
		app = strings.Replace(app, `"crypto/sha256"`, "\"crypto/sha1\"\n\t\"crypto/sha256\"\n\t\"crypto/sha512\"", 1)
		app = strings.Replace(app, `"crypto/md5"`, "\"crypto/dsa\"\n\t\"crypto/md5\"", 1)
	}
	return map[string]string{
		"go.mod": "module " + synthMod + "\n\ngo 1.22\n",
		"inventory/inv.go": `package inventory

type Asset struct{ Algorithm string }

func A() []Asset {
	return []Asset{{Algorithm: "SHA-256"}, {Algorithm: "AES-256-GCM"}}
}
`,
		"app/app.go": app,
		// a test file must never count
		"app/app_test.go": "package app\n\nimport \"crypto/rc4\"\n\nvar _ = rc4.KeySizeError(0)\n",
	}
}

func writeFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for n, c := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func run(t *testing.T, files map[string]string, allow []Allow) Result {
	t.Helper()
	dir := writeFixture(t, files)
	refs, _, _, loadErrs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loadErrs != 0 {
		t.Fatalf("fixture has %d package errors; the fixture is broken, not the tool", loadErrs)
	}
	declared, err := Declared(filepath.Join(dir, "inventory"))
	if err != nil {
		t.Fatal(err)
	}
	// the fixture declares its non-inventory tokens the way the repo does, via an extra row
	extra := []Extra{{Token: "CSPRNG"}, {Token: "MD5"}, {Token: "TLS1.2"}}
	return Evaluate(refs, declared, extra, allow)
}

var allowMD5 = []Allow{{File: "app/app.go", Func: "Allowed", Token: "MD5", Reason: "fixture"}}

// Green on the known-good fixture, red on the planted one.
func TestOracleCleanFixtureIsGreen(t *testing.T) {
	r := run(t, synthFiles(false), allowMD5)
	if len(r.Undeclared) != 0 || len(r.UnlistedWeak) != 0 || len(r.StaleAllow) != 0 {
		t.Fatalf("clean fixture not green: undeclared=%v weak=%v stale=%v", r.Undeclared, r.UnlistedWeak, r.StaleAllow)
	}
	if len(r.AllowedWeak) != 1 || r.AllowedWeak[0].Token != "MD5" {
		t.Fatalf("allowlisted md5 not reported as allowed: %+v", r.AllowedWeak)
	}
	for _, want := range []string{"AES", "GCM", "SHA-256", "MD5", "TLS1.2"} {
		if r.ActualTokens[want] == 0 {
			t.Errorf("actual token %s not found", want)
		}
	}
	if r.ActualTokens["RC4"] != 0 {
		t.Error("a _test.go reference was counted")
	}
}

func TestOracleReportsPlantedUndeclaredAndWeak(t *testing.T) {
	r := run(t, synthFiles(true), allowMD5)
	if _, ok := r.Undeclared["SHA-512"]; !ok {
		t.Errorf("undeclared sha512 not reported: %v", r.Undeclared)
	}
	if _, ok := r.Undeclared["SHA-256"]; ok {
		t.Error("declared sha256 reported as undeclared")
	}
	if _, ok := r.Undeclared["AES"]; ok {
		t.Error("declared AES reported as undeclared")
	}
	got := map[string]bool{}
	for _, w := range r.UnlistedWeak {
		got[w.Weak[0]+"@"+w.Func] = true
	}
	for _, want := range []string{"SHA-1@Weak", "RSA<2048@SmallKey", "TLS1.0@Old", "DSA@Legacy", "MD4@OldHashes", "RIPEMD160@OldHashes", "DES@PemCipher"} {
		if !got[want] {
			t.Errorf("UNLISTED-WEAK %s missing, got %v", want, got)
		}
	}
	if _, ok := r.Undeclared["P-224"]; !ok {
		t.Errorf("elliptic.P224() was dropped, not reported as undeclared: %v", r.Undeclared)
	}
	if got["MD5@Allowed"] {
		t.Error("allowlisted md5 reported as unlisted")
	}
}

func TestOracleStaleAllowIsReported(t *testing.T) {
	stale := append([]Allow{{File: "app/gone.go", Func: "X", Token: "RC4", Reason: "fixture"}}, allowMD5...)
	r := run(t, synthFiles(false), stale)
	if len(r.StaleAllow) != 1 || r.StaleAllow[0].Token != "RC4" {
		t.Fatalf("stale allow row not reported: %+v", r.StaleAllow)
	}
}

func TestCanon(t *testing.T) {
	cases := map[string][]string{
		"AES-256-GCM":                   {"AES", "GCM"},
		"HMAC-SHA256":                   {"HMAC", "SHA-256"},
		"PBKDF2-HMAC-SHA256":            {"HMAC", "PBKDF2", "SHA-256"},
		"RSA-OAEP-256":                  {"OAEP", "RSA", "SHA-256"},
		"ECDSA-P256":                    {"ECDSA", "P-256"},
		"SHA256WithRSA":                 {"RSA", "SHA-256"},
		"ECDSAWithSHA1":                 {"ECDSA", "SHA-1"},
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA": {"3DES", "CBC", "RSA"},
		"VersionTLS12":                  {"TLS1.2"},
		"VersionTLS13":                  {"TLS1.3"},
		"X25519MLKEM768":                {"ML-KEM-768", "X25519"},
		"RS256":                         {"PKCS1v15", "RSA", "SHA-256"},
		"EdDSA":                         {"Ed25519"},
		"SCRAM-SHA-1":                   {"SHA-1"},
		"MD5":                           {"MD5"},
		"DES":                           {"DES"},
		"Ed25519":                       {"Ed25519"},
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": {"AES", "ECDH", "ECDSA", "GCM", "SHA-256"},
	}
	for in, want := range cases {
		if got := Canon(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Canon(%q) = %v, want %v", in, got, want)
		}
	}
	// SHA-1 hides in the bare _SHA suffix of a CBC suite
	if got := tlsSuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"); !contains(got, "SHA-1") || !contains(got, "CBC") {
		t.Errorf("tlsSuite missed SHA-1/CBC: %v", got)
	}
}

func contains(s []string, x string) bool { return slices.Contains(s, x) }

// The checked-in declarations and allowlist must be well formed, every
// declared-extra row must be backed by its document, and every allowlist row
// must name a file that exists.
func TestRepoLedgersAreWellFormed(t *testing.T) {
	ex, err := ReadExtra("declared-extra.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ex {
		b, err := os.ReadFile(filepath.Join("..", "..", e.Source))
		if err != nil {
			t.Fatalf("declared-extra %s: %v", e.Token, err)
		}
		if !strings.Contains(string(b), e.Marker) {
			t.Errorf("declared-extra %s: %s does not contain %q", e.Token, e.Source, e.Marker)
		}
	}
	al, err := ReadAllow("weak-allow.d")
	if err != nil {
		t.Fatal(err)
	}
	if len(al) == 0 {
		t.Fatal("weak-allow.d yielded no rows")
	}
	for _, a := range al {
		if _, err := os.Stat(filepath.Join("..", "..", a.File)); err != nil {
			t.Errorf("allowlist row names a missing file: %s", a.File)
		}
		if _, ok := weakTokens[a.Token]; !ok {
			t.Errorf("allowlist token %q is not a weak token", a.Token)
		}
	}
}

func TestAllowRowWithoutReasonIsRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.tsv")
	if err := os.WriteFile(p, []byte("f.go\tF\tMD5\t \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAllow(p); err == nil {
		t.Fatal("a row with an empty reason was accepted")
	}
}

// Every weak token the scanner can emit, including the synthetic RSA<2048 and
// the legacy packages of pkgToken, must be allowlistable.
func TestEmittedWeakTokensAreAllowlistable(t *testing.T) {
	for _, tok := range []string{"RSA<2048", pkgToken["crypto/dsa"], pkgToken["golang.org/x/crypto/md4"], pkgToken["golang.org/x/crypto/blowfish"], pkgToken["golang.org/x/crypto/cast5"]} {
		if _, ok := weakTokens[tok]; !ok {
			t.Errorf("weak token %q cannot be allowlisted", tok)
		}
	}
}

func TestStrictFailsOnLoadErrorAndUnmapped(t *testing.T) {
	if strictFails(Result{}, 0, 0) {
		t.Fatal("an empty result with no load errors fails -strict")
	}
	if !strictFails(Result{}, 0, 1) {
		t.Fatal("a package load error does not fail -strict")
	}
	if !strictFails(Result{}, 1, 0) {
		t.Fatal("an UNMAPPED crypto reference does not fail -strict")
	}
}

// A crypto reference the tool cannot classify is surfaced as UNMAPPED, never dropped:
// the clean fixture has none, a planted crypto.BLAKE2b_256 is one.
func TestUnclassifiedCryptoReferenceIsUnmapped(t *testing.T) {
	load := func(files map[string]string) int {
		refs, unm, _, loadErrs, err := Load(writeFixture(t, files))
		if err != nil || loadErrs != 0 {
			t.Fatalf("Load: err=%v loadErrs=%d refs=%d", err, loadErrs, len(refs))
		}
		return len(unm)
	}
	if n := load(synthFiles(false)); n != 0 {
		t.Fatalf("clean fixture has %d unmapped references", n)
	}
	files := synthFiles(false)
	files["app/app.go"] = strings.Replace(files["app/app.go"], `"crypto/aes"`, "\"crypto\"\n\t\"crypto/aes\"", 1) +
		"\nvar _ = crypto.BLAKE2b_256\n"
	if n := load(files); n == 0 {
		t.Fatal("crypto.BLAKE2b_256 was dropped, not reported as UNMAPPED")
	}
}

func TestInRootRejectsSibling(t *testing.T) {
	for abs, want := range map[string]bool{"/r/a.go": true, "/r/x/a.go": true, "/rx/a.go": false, "/r": false} {
		if got := inRoot(abs, "/r"); got != want {
			t.Errorf("inRoot(%q, /r) = %v, want %v", abs, got, want)
		}
	}
}

func TestFuzzProbesAreTooling(t *testing.T) {
	if s := scopeOf("internal/fuzzutil/archdiff/libs.go"); s != "tooling" {
		t.Fatalf("internal/fuzzutil scope = %s, want tooling", s)
	}
}
