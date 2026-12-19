// Package trustembed proves the release trust anchors end to end (#4889, ADR-062): the CLI is
// built by `make build-cli` exactly as a release build would (no TRUST_* variables), its keys
// come from the key files the Makefile reads (deploy/trust/*.pub, pointed at a temp dir via
// TRUST_KEYS_DIR), the key pairs come from the built CLI's own `keyorix trust keygen`, and the
// artifacts are signed with the public library calls the issuance side uses
// (scripts/airgap-proof/airgapkit). It also drives `make trust-keys-check`, the gate
// `make release` depends on.
//
// What it does not cover: the cross-compiled `make release` binaries themselves (the same
// CLI_VERSION_LDFLAGS feed both, see cli/cmd/trust_ldflags_test.go) and the GitHub release
// workflow (it calls `make release`; see docs/operations/trust-key-custody.md).
package trustembed

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

const repoRoot = "../../.."

// cleanEnv is the test process environment without TRUST_* overrides, so make falls back to
// the key files exactly as a release build with no variables does.
func cleanEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "TRUST_") || strings.HasPrefix(kv, "MAKEFLAGS=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func runMake(t *testing.T, args ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Fatalf("make not found: %v", err)
	}
	cmd := exec.Command("make", append([]string{"-s", "-C", repoRoot}, args...)...) // #nosec G204 -- fixed binary, test-controlled args
	cmd.Env = cleanEnv()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// buildCLI runs `make build-cli` with the key files read from keysDir and returns the binary.
func buildCLI(t *testing.T, keysDir string) string {
	t.Helper()
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	// build-cli writes to $(CURDIR)/$(BUILD_DIR)/$(BINARY_CLI): BUILD_DIR must be relative.
	rel, err := filepath.Rel(absRoot, outDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("building the CLI with make build-cli (keys from %s)", keysDir)
	if out, err := runMake(t, "build-cli", "BUILD_DIR="+rel, "BINARY_CLI=keyorix", "TRUST_KEYS_DIR="+keysDir); err != nil {
		t.Fatalf("make build-cli: %v\n%s", err, out)
	}
	return filepath.Join(outDir, "keyorix")
}

func run(bin string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...) // #nosec G204 -- the CLI this test just built
	cmd.Env = cleanEnv()
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	return buf.String(), err
}

var specRE = regexp.MustCompile(`Keys?B64=([A-Za-z0-9._-]+=[A-Za-z0-9+/]+=*)@[0-9]{4}-[0-9]{2}-[0-9]{2}"`)

// keygen runs `keyorix trust keygen` and returns the private key PEM path and the
// "keyID=base64" part of the line it prints for embedding (callers add their own validity end).
func keygen(t *testing.T, bin, purpose, keyID string) (privPath, spec string) {
	t.Helper()
	dir := t.TempDir()
	out, err := run(bin, "trust", "keygen", "--purpose", purpose, "--key-id", keyID, "--valid-until", "2999-12-31", "--dir", dir)
	if err != nil {
		t.Fatalf("trust keygen %s %s: %v\n%s", purpose, keyID, err, out)
	}
	m := specRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("trust keygen printed no keyID=base64 spec:\n%s", out)
	}
	return filepath.Join(dir, keyID+".private.pem"), m[1]
}

func readKey(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- written by keygen in a temp dir
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signBundle writes a one-component v0.97.1 bundle naming keyID, signed with the key at privPath.
func signBundle(t *testing.T, privPath, keyID string) string {
	t.Helper()
	priv, err := bundleverify.ParsePrivateKeyPEM(readKey(t, privPath))
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "keyorix-server"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := bundleverify.BuildManifest(src, "v0.97.1", keyID, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := bundleverify.Sign(m, priv)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "bundle.tar")
	f, err := os.Create(out) // #nosec G304 -- temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := bundleverify.WriteBundle(f, src, m, sig); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

// signLicense writes a 90-day license token naming keyID, signed with the key at privPath.
func signLicense(t *testing.T, privPath, keyID string) string {
	t.Helper()
	priv, err := licenseverify.ParsePrivateKeyPEM(readKey(t, privPath))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tok, err := licenseverify.Issue(licenseverify.License{
		Licensee: "trustembed test", Plan: "test", Features: []string{"airgap_updates"},
		IssuedAt: now, NotAfter: now.Add(90 * 24 * time.Hour), KeyID: keyID,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "license.token")
	if err := os.WriteFile(out, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func verifyBundle(bin, bundle string) (string, error) {
	return run(bin, "bundle", "verify", "--installed-version", "v0.97.0", bundle)
}

func installLicense(t *testing.T, bin, token string) (string, error) {
	return run(bin, "license", "install", "--dest", filepath.Join(t.TempDir(), "license.token"), token)
}

func writeKeyFile(t *testing.T, path string, lines ...string) {
	t.Helper()
	body := "# Keyorix release trust anchor: PUBLIC key(s) only, one \"<key-id>=<base64>\" per line.\n" +
		strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustRefuse(t *testing.T, what, out string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want refused with %q\n%s", what, want, out)
		return
	}
	if !strings.Contains(out, want) {
		t.Errorf("%s: refused, but output lacks %q:\n%s", what, want, out)
	}
}

// TestReleaseBuildWithoutKeyFiles_TrustsNothing is the #4889 symptom: a release-style build
// with no key files embeds no key, so every bundle and license is refused, however it was
// signed. It stays true after the fix for a dev build; `make release` refuses such a build
// (TestTrustKeysCheck).
func TestReleaseBuildWithoutKeyFiles_TrustsNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI with make; runs in the full test suite")
	}
	bin := buildCLI(t, t.TempDir())
	updPriv, _ := keygen(t, bin, "update", "upd-test")
	licPriv, _ := keygen(t, bin, "license", "lic-test")

	out, err := verifyBundle(bin, signBundle(t, updPriv, "upd-test"))
	mustRefuse(t, "bundle verify, no key files", out, err, "no trusted keys configured for purpose")
	out, err = installLicense(t, bin, signLicense(t, licPriv, "lic-test"))
	mustRefuse(t, "license install, no key files", out, err, "no trusted keys configured for purpose")
}

// TestReleaseBuildEmbedsCommittedKeyFiles is the fix: with the public halves in the key files,
// the built CLI accepts what the matching private keys sign and refuses everything else.
func TestReleaseBuildEmbedsCommittedKeyFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI with make; runs in the full test suite")
	}
	// Keys come from a key-less build's keygen: keygen needs no trust anchors.
	gen := buildCLI(t, t.TempDir())
	updPriv, updSpec := keygen(t, gen, "update", "upd-test")
	licPriv, licSpec := keygen(t, gen, "license", "lic-test")
	otherPriv, _ := keygen(t, gen, "update", "upd-other")               // never embedded
	revokedPriv, _ := keygen(t, gen, "update", "upd-revoked")           // was trusted, line removed
	expiredPriv, expiredSpec := keygen(t, gen, "update", "upd-expired") // embedded, validity end passed

	keys := t.TempDir()
	// upd-test carries a validity end far ahead, upd-expired one long past: the built binary
	// checks both against its own clock (the release gate would refuse the past date, this
	// build does not run it).
	writeKeyFile(t, filepath.Join(keys, "update.pub"), "# upd-revoked removed (rotation)", updSpec+"@2999-12-31", expiredSpec+"@2001-01-01")
	writeKeyFile(t, filepath.Join(keys, "license.pub"), licSpec)
	bin := buildCLI(t, keys)

	if out, err := verifyBundle(bin, signBundle(t, updPriv, "upd-test")); err != nil || !strings.Contains(out, "Bundle verified") {
		t.Errorf("bundle signed by the embedded update key: err=%v\n%s", err, out)
	}
	if out, err := installLicense(t, bin, signLicense(t, licPriv, "lic-test")); err != nil || !strings.Contains(out, "Installed license") {
		t.Errorf("license signed by the embedded license key: err=%v\n%s", err, out)
	}

	out, err := verifyBundle(bin, signBundle(t, expiredPriv, "upd-expired"))
	mustRefuse(t, "bundle signed by an embedded key past its validity end", out, err, "past its validity end")
	if !strings.Contains(out, `"upd-expired"`) || !strings.Contains(out, "2001-01-01") {
		t.Errorf("the expiry refusal must name the key-id and the date:\n%s", out)
	}
	out, err = verifyBundle(bin, signBundle(t, otherPriv, "upd-test"))
	mustRefuse(t, "bundle naming upd-test, signed by a different key", out, err, "signature verification failed")
	out, err = verifyBundle(bin, signBundle(t, revokedPriv, "upd-revoked"))
	mustRefuse(t, "bundle signed by a removed (revoked) key-id", out, err, "no trusted key for key-id")
	out, err = verifyBundle(bin, signBundle(t, licPriv, "lic-test"))
	mustRefuse(t, "bundle signed by the license key", out, err, "no trusted key for key-id")

	out, err = installLicense(t, bin, signLicense(t, otherPriv, "lic-test"))
	mustRefuse(t, "license naming lic-test, signed by a different key", out, err, "signature")
	out, err = installLicense(t, bin, signLicense(t, revokedPriv, "lic-revoked"))
	mustRefuse(t, "license naming an unknown key-id", out, err, "no trusted key for key-id")
	out, err = installLicense(t, bin, signLicense(t, updPriv, "upd-test"))
	mustRefuse(t, "license signed by the update key", out, err, "no trusted key for key-id")
}

// TestReleaseDependsOnTrustKeysCheck keeps the gate on the target release.yml calls.
func TestReleaseDependsOnTrustKeysCheck(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^release:[^\n]*\btrust-keys-check\b`).Match(src) {
		t.Fatal("Makefile: `release` must depend on trust-keys-check, or a release can ship without trust keys (#4889)")
	}
}

// TestTrustKeysCheck drives the release gate against good and bad key files.
func TestTrustKeysCheck(t *testing.T) {
	const (
		upd  = "upd-2026=Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM="
		lic  = "lic-2026=g/ivO0JTDk2u42W3ZRojV/w3rUZSVQ5ToP0j+BuEXgA="
		zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	)
	cases := []struct {
		name       string
		update     []string // nil: no file
		license    []string
		extra      []string // extra make arguments
		wantOK     bool
		wantOutput string
	}{
		{name: "both files valid", update: []string{upd + "@2999-12-31"}, license: []string{lic + "@2999-12-31"}, wantOK: true, wantOutput: `ok: license key "lic-2026"`},
		{name: "both files missing", wantOutput: "update.pub is missing or empty"},
		{name: "license file missing", update: []string{upd}, wantOutput: "license.pub is missing or empty"},
		{name: "only comments", update: []string{"# no key yet"}, license: []string{lic}, wantOutput: "update.pub is missing or empty"},
		{name: "placeholder text", update: []string{"upd-2026=PLACEHOLDER"}, license: []string{lic}, wantOutput: "not the base64 of a 32-byte Ed25519 public key"},
		{name: "all-zero key", update: []string{"upd-2026=" + zero}, license: []string{lic}, wantOutput: "all-zero placeholder"},
		{name: "short key", update: []string{"upd-2026=Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0K=="}, license: []string{lic}, wantOutput: "not the base64"},
		{name: "missing key-id", update: []string{"=Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM="}, license: []string{lic}, wantOutput: "bad update key-id"},
		{name: "duplicate key-id", update: []string{upd, "upd-2026=hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk="}, license: []string{lic}, wantOutput: `duplicate update key-id "upd-2026"`},
		{name: "key-id shared across purposes", update: []string{upd}, license: []string{"upd-2026=g/ivO0JTDk2u42W3ZRojV/w3rUZSVQ5ToP0j+BuEXgA="}, wantOutput: "used for both update and license"},
		{name: "public key shared across purposes", update: []string{upd}, license: []string{"lic-2026=Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM="}, wantOutput: "same public key is trusted for both"},
		{name: "two update keys (rotation overlap)", update: []string{upd + "@2999-01-31", "upd-2027=hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk=@2999-12-31"}, license: []string{lic + "@2999-12-31"}, wantOK: true, wantOutput: `ok: update key "upd-2027"`},
		{name: "validity end in the future", update: []string{upd + "@2999-12-31"}, license: []string{lic + "@2999-12-31"}, wantOK: true, wantOutput: `ok: update key "upd-2026" = Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM= (from`},
		{name: "validity end shown", update: []string{upd + "@2999-12-31"}, license: []string{lic + "@2999-12-31"}, wantOK: true, wantOutput: "valid through 2999-12-31 UTC"},
		// D1 (2026-12-18): a key file line needs a validity end; a make variable does not.
		{name: "old format next to a dated key", update: []string{upd, "upd-2027=hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk=@2999-01-31"}, license: []string{lic + "@2999-12-31"}, wantOutput: "update.pub line 2: no validity end"},
		{name: "license key without validity end", update: []string{upd + "@2999-12-31"}, license: []string{lic}, wantOutput: "license.pub line 2: no validity end"},
		{name: "validity end in the past", update: []string{upd + "@2001-01-01"}, license: []string{lic}, wantOutput: `validity end "@2001-01-01" is in the past`},
		{name: "validity end not a calendar date", update: []string{upd}, license: []string{lic + "@2999-02-30"}, wantOutput: `license key "lic-2026" validity end "@2999-02-30" is not a calendar date`},
		{name: "validity end month 13", update: []string{upd + "@2999-13-01"}, license: []string{lic}, wantOutput: "is not a calendar date"},
		{name: "validity end empty", update: []string{upd + "@"}, license: []string{lic}, wantOutput: `validity end "@" is not @YYYY-MM-DD`},
		{name: "validity end not zero-padded", update: []string{upd + "@2999-1-1"}, license: []string{lic}, wantOutput: "is not @YYYY-MM-DD"},
		{name: "validity end twice", update: []string{upd + "@2999-01-01@2999-02-01"}, license: []string{lic}, wantOutput: "is not @YYYY-MM-DD"},
		{name: "duplicate key-id with dates", update: []string{upd + "@2999-01-01", "upd-2026=hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk=@2999-06-01"}, license: []string{lic}, wantOutput: `duplicate update key-id "upd-2026"`},
		{name: "public key shared across purposes, different dates", update: []string{upd + "@2999-01-01"}, license: []string{"lic-2026=Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM=@2999-06-01"}, wantOutput: "same public key is trusted for both"},
		{name: "command line overrides missing files", extra: []string{"TRUST_UPDATE_KEYS=" + upd, "TRUST_LICENSE_KEYS=" + lic}, wantOK: true, wantOutput: "from TRUST_UPDATE_KEYS (command line)"},
		{name: "command line empty value", extra: []string{"TRUST_UPDATE_KEYS=", "TRUST_LICENSE_KEYS=" + lic}, wantOutput: "TRUST_UPDATE_KEYS (command line) is missing or empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.update != nil {
				writeKeyFile(t, filepath.Join(dir, "update.pub"), tc.update...)
			}
			if tc.license != nil {
				writeKeyFile(t, filepath.Join(dir, "license.pub"), tc.license...)
			}
			out, err := runMake(t, append([]string{"trust-keys-check", "TRUST_KEYS_DIR=" + dir}, tc.extra...)...)
			if tc.wantOK != (err == nil) {
				t.Fatalf("make trust-keys-check: err=%v, want ok=%v\n%s", err, tc.wantOK, out)
			}
			if !strings.Contains(out, tc.wantOutput) {
				t.Fatalf("output lacks %q:\n%s", tc.wantOutput, out)
			}
			if !tc.wantOK && !strings.Contains(out, "refusing the release build") {
				t.Fatalf("a failed check must say it refuses the release:\n%s", out)
			}
		})
	}
}

// TestTrustKeysSpecDropsShellSyntax: `spec` output lands inside shell and make recipes
// (-ldflags "..."), so a key file line carrying shell syntax must be dropped with a warning on
// stderr that does not repeat it, while valid lines before and after it still come through.
func TestTrustKeysSpecDropsShellSyntax(t *testing.T) {
	const (
		upd  = "upd-2026=Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM="
		upd2 = "upd-2027=hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk=@2999-12-31" // the validity end passes through
	)
	for i, bad := range []string{"evil=$(touch pwned)", "evil=`touch pwned`", `evil="x"; touch pwned`, "a=b,c=d", "x=y|z"} {
		// The case name is the index: the subtest name would end up in the temp path that
		// the warning prints, and the "not repeated" check below must not match the path.
		t.Run("case"+string(rune('0'+i)), func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "update.pub")
			writeKeyFile(t, file, upd, bad, upd2)
			cmd := exec.Command("sh", filepath.Join(repoRoot, "scripts/release/trust-keys.sh"), "spec", file) // #nosec G204 -- fixed script, test-controlled path
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("spec: %v\n%s", err, stderr.String())
			}
			if got, want := strings.TrimSpace(stdout.String()), upd+","+upd2; got != want {
				t.Fatalf("spec = %q, want %q (the unsafe line must be dropped, the valid ones kept)", got, want)
			}
			if !strings.Contains(stderr.String(), "WARNING") || !strings.Contains(stderr.String(), "line 3 ignored") {
				t.Fatalf("spec must warn about the dropped line (line 3, after the header comment and the first key):\n%s", stderr.String())
			}
			if strings.Contains(stderr.String(), "touch") || strings.Contains(stderr.String(), "evil") {
				t.Fatalf("the warning must not repeat the dropped line:\n%s", stderr.String())
			}
		})
	}
}

// weakPoints lists every 32-byte encoding a trust key must not have: the seven small-order y
// values (libsodium's blocklist; pkg/trust's weakkey_test.go checks the same list against the
// curve) with both sign bits, and every y >= p (p+0 .. p+18) with both sign bits. y = p and
// y = p+1 are in both groups, so the set has 7*2 + 19*2 - 4 = 48 members. The list is kept
// here on purpose, apart from the script's and pkg/trust's copies, so the test compares three
// copies, not one with itself.
func weakPoints(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	var out []string
	add := func(enc []byte) {
		for _, sign := range []byte{0x00, 0x80} {
			e := append([]byte(nil), enc...)
			e[31] = e[31]&0x7f | sign
			if b := base64.StdEncoding.EncodeToString(e); !seen[b] {
				seen[b] = true
				out = append(out, b)
			}
		}
	}
	for _, h := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"0100000000000000000000000000000000000000000000000000000000000000", // identity
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p-1, order 2
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p, order 4
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p+1, identity
	} {
		enc, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		add(enc)
	}
	for v := range 19 {
		enc := bytes.Repeat([]byte{0xff}, 32)
		enc[0] = byte(0xed + v)
		enc[31] = 0x7f
		add(enc)
	}
	if len(out) != 48 {
		t.Fatalf("listed %d weak encodings, want 48", len(out))
	}
	return out
}

func runTrustKeysCheck(t *testing.T, update, license string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", filepath.Join(repoRoot, "scripts/release/trust-keys.sh"), "check", update, "update.pub", license, "license.pub") // #nosec G204 -- fixed script, test-controlled args
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestTrustKeysCheckRefusesWeakPoints is the release-gate half of the small-order refusal
// (TRUST-AUDIT-1 a3): every small-order and non-canonical encoding (all 48) is refused by
// `trust-keys.sh check`, naming its key-id, and pkg/trust refuses the same set at run time, so
// the gate and the binary agree. Real keys pass both.
func TestTrustKeysCheckRefusesWeakPoints(t *testing.T) {
	const lic = "lic-2026=g/ivO0JTDk2u42W3ZRojV/w3rUZSVQ5ToP0j+BuEXgA="
	weak := weakPoints(t)
	entries := make([]string, len(weak))
	for i, b := range weak {
		entries[i] = fmt.Sprintf("weak-%02d=%s", i, b)
	}
	out, err := runTrustKeysCheck(t, strings.Join(entries, ","), lic)
	if err == nil {
		t.Fatalf("check accepted small-order / non-canonical keys:\n%s", out)
	}
	for i, b := range weak {
		line := regexp.MustCompile(fmt.Sprintf(`(?m)^trust-keys: FAIL: update\.pub: update key "weak-%02d" (is a small-order point|is a non-canonical point encoding|is the all-zero placeholder)`, i))
		if !line.MatchString(out) {
			t.Errorf("weak-%02d (%s) is not refused as a weak point by the gate", i, b)
		}
		raw, _ := base64.StdEncoding.DecodeString(b)
		if err := trust.NewRegistry().Add(trust.PurposeUpdate, "weak", ed25519.PublicKey(raw)); err == nil {
			t.Errorf("weak-%02d (%s): the gate refuses it but pkg/trust accepts it", i, b)
		}
	}
	if t.Failed() {
		t.Logf("check output:\n%s", out)
	}

	good := make([]string, 50)
	for i := range good {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		good[i] = fmt.Sprintf("upd-%02d=%s", i, base64.StdEncoding.EncodeToString(pub))
	}
	if out, err := runTrustKeysCheck(t, strings.Join(good, ","), lic); err != nil {
		t.Fatalf("check refused generated keys:\n%s", out)
	}
}
