package ci_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// certFixtureHorizon is how far ahead of NotAfter a checked-in certificate
// fixture is reported: a fixture that a test treats as valid must have more
// than a year left, so a calendar rollover never turns it into "the past".
const certFixtureHorizon = 365 * 24 * time.Hour

// certFixtureShortLived lists checked-in certificates that are short-lived or
// expired on purpose. A file whose name contains "expired" needs no row.
var certFixtureShortLived = map[string]string{
	"scripts/release/testdata/real-v0.96.3/assets/checksums.txt.pem": "real 10-minute cosign leaf replayed from the v0.96.3 release; verify-release.sh checks its identity, issuer and signature only, never its validity window",
}

var certFixtureSkipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".scratch": true, "tmp": true, ".gopath": true}

// certsIn returns the certificates in a fixture: plain PEM, or PEM wrapped in
// one more layer of base64 (the form cosign writes next to release assets).
func certsIn(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	collect := func(b []byte) {
		for {
			var blk *pem.Block
			blk, b = pem.Decode(b)
			if blk == nil {
				return
			}
			if blk.Type != "CERTIFICATE" {
				continue
			}
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
	collect(data)
	if len(out) == 0 {
		if dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(data)), "")); err == nil {
			collect(dec)
		}
	}
	return out
}

// certFixtureFiles walks root for *.pem, *.crt and *.cer files and returns their
// slash-separated paths relative to root, sorted.
func certFixtureFiles(t testing.TB, root string) []string {
	t.Helper()
	var rels []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (certFixtureSkipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".redproof-")) {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(d.Name())) {
		case ".pem", ".crt", ".cer":
			rel, _ := filepath.Rel(root, path)
			rels = append(rels, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(rels)
	return rels
}

// certFixtureExpiries returns one dated row per certificate in the *.pem, *.crt
// and *.cer files under root: the day the certificate gets within
// certFixtureHorizon of NotAfter. Files named *expired* and rows in shortLived
// are skipped.
func certFixtureExpiries(t testing.TB, root string, shortLived map[string]string) []guardrules.Expiry {
	t.Helper()
	var rows []guardrules.Expiry
	for _, rel := range certFixtureFiles(t, root) {
		if strings.Contains(strings.ToLower(filepath.Base(rel)), "expired") {
			continue
		}
		if _, ok := shortLived[rel]; ok {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- walking the repository
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range certsIn(data) {
			rows = append(rows, guardrules.Expiry{
				Source:  rel,
				Key:     fmt.Sprintf("cert #%d CN=%s NotAfter=%s", i, c.Subject.CommonName, c.NotAfter.UTC().Format(time.RFC3339)),
				Expires: c.NotAfter.Add(-certFixtureHorizon).UTC().Format(guardrules.DateLayout),
				Note:    "checked-in certificate fixture has under 365 days left: regenerate it with 10+ years, mint it at run time, or name it *expired* if it is meant to be expired",
			})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Source+rows[i].Key < rows[j].Source+rows[j].Key })
	return rows
}

// certFixtureRowPath is this guard's own guard-inputs row.
const certFixtureRowPath = "scripts/ci/guard-inputs.d/scripts__ci__cert_fixtures_guard_test.go.tsv"

// unregisteredCertFiles returns the files in rels whose extension the row's input
// globs (column 2 of the guard-inputs row; "!glob" entries are not inputs) do not
// name. The registry refuses a glob that matches no tracked file, so the row lists
// only the extensions that exist today; this is what tells the author of the first
// *.crt or *.cer fixture to add "**/*.crt" or "**/*.cer" to the row. Matching is
// textual (an input glob ending in "*"+ext), not a full glob match.
func unregisteredCertFiles(rels []string, globs string) []string {
	var inputs []string
	for _, g := range strings.Split(globs, ",") {
		if g = strings.TrimSpace(g); g != "" && !strings.HasPrefix(g, "!") {
			inputs = append(inputs, g)
		}
	}
	var out []string
	for _, rel := range rels {
		ext := strings.ToLower(filepath.Ext(rel))
		ok := false
		for _, g := range inputs {
			if strings.HasSuffix(g, "*"+ext) {
				ok = true
				break
			}
		}
		if !ok {
			out = append(out, rel)
		}
	}
	return out
}

// TestCertFixtureExtensionsAreRegistered fails when a checked-in certificate file
// has an extension the guard-inputs row does not list as an input: the guard would
// read the file, but a change to it alone would run no test in the docs-guards job.
func TestCertFixtureExtensionsAreRegistered(t *testing.T) {
	root := srcpath.RepoRoot()
	row, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(certFixtureRowPath))) // #nosec G304 -- fixed repo path
	if err != nil {
		t.Fatal(err)
	}
	cols := strings.Split(strings.TrimSpace(string(row)), "\t")
	if len(cols) != 3 {
		t.Fatalf("%s: want 3 tab-separated columns, got %d", certFixtureRowPath, len(cols))
	}
	for _, rel := range unregisteredCertFiles(certFixtureFiles(t, root), cols[1]) {
		t.Errorf("%s: its extension is not an input glob of %s; add **/*%s to column 2 (the registry accepts it now that a tracked file matches)", rel, certFixtureRowPath, strings.ToLower(filepath.Ext(rel)))
	}
}

// TestCertFixtureExtensionCheckFlagsUnlistedExtensions is the red/green proof for
// the check above: .pem listed means .pem files pass, a .crt or .cer with no glob
// is reported (case-insensitively), and a "!glob" entry does not count as an input.
func TestCertFixtureExtensionCheckFlagsUnlistedExtensions(t *testing.T) {
	rels := []string{"a/x.pem", "b/y.crt", "c/z.CER"}
	if got := unregisteredCertFiles(rels, "**/*.pem,!**/*.md"); len(got) != 2 || got[0] != "b/y.crt" || got[1] != "c/z.CER" {
		t.Fatalf("want b/y.crt and c/z.CER reported, got %v", got)
	}
	if got := unregisteredCertFiles(rels, "**/*.pem,**/*.crt,**/*.cer"); len(got) != 0 {
		t.Fatalf("all three extensions are listed, want nothing reported, got %v", got)
	}
	if got := unregisteredCertFiles(rels, "**/*.pem,!**/*.crt,!**/*.cer"); len(got) != 2 {
		t.Fatalf("a !glob is not an input, want .crt and .cer reported, got %v", got)
	}
}

// TestCertFixturesNotExpired fails (nightly, through guardrules.CheckExpiry;
// never at PR time, docs/guard-rollout-contract.md rule 1) when a checked-in
// certificate fixture not named *expired* has NotAfter within 365 days of the
// nightly job's day.
func TestCertFixturesNotExpired(t *testing.T) {
	for _, r := range certFixtureExpiries(t, srcpath.RepoRoot(), certFixtureShortLived) {
		guardrules.CheckExpiry(t, r)
	}
}

// TestCertFixtureShortLivedRowsExist keeps the allowlist honest: a row must
// name a file that is still checked in and still holds a certificate.
func TestCertFixtureShortLivedRowsExist(t *testing.T) {
	root := srcpath.RepoRoot()
	for rel, why := range certFixtureShortLived {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- fixed allowlist
		if err != nil {
			t.Errorf("%s: allowlist row points at a missing file: %v", rel, err)
			continue
		}
		if len(certsIn(data)) == 0 {
			t.Errorf("%s: allowlist row points at a file with no certificate (%s)", rel, why)
		}
	}
}

func mintCertPEM(t testing.TB, nb, na time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture"}, NotBefore: nb, NotAfter: na}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// recCertTB records what CheckExpiry reports instead of failing the test.
type recCertTB struct {
	testing.TB
	errs []string
}

func (r *recCertTB) Errorf(f string, a ...any) { r.errs = append(r.errs, fmt.Sprintf(f, a...)) }
func (r *recCertTB) Logf(string, ...any)       {}

// TestCertFixtureGuardFlagsShortLivedFixturesNotExpired is the red/green proof:
// a fixture with a year left is reported once the nightly day passes
// NotAfter-365d, a long-lived one never, and *expired* names, allowlisted
// files and non-certificates are ignored. The clock is the test's own
// KEYORIX_GUARD_EXPIRY_TODAY value, never the wall clock. It calls CheckExpiry,
// so it carries the NotExpired suffix the nightly job selects on
// (TestCheckExpiryCallersAreNamedNotExpired).
func TestCertFixtureGuardFlagsShortLivedFixturesNotExpired(t *testing.T) {
	dir := t.TempDir()
	nb := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	soon := mintCertPEM(t, nb, time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC))
	write("soon.pem", soon)
	write("wrapped.crt", []byte(base64.StdEncoding.EncodeToString(soon)))
	write("long.cer", mintCertPEM(t, nb, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)))
	write("old-expired.pem", soon)
	write("allowed.pem", soon)
	write("notes.pem", []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))

	rows := certFixtureExpiries(t, dir, map[string]string{"allowed.pem": "test"})
	if len(rows) != 3 {
		t.Fatalf("want 3 rows (soon.pem, wrapped.crt, long.cer), got %d: %+v", len(rows), rows)
	}

	run := func(today string) []string {
		t.Setenv(guardrules.EnvExpiryToday, today)
		t.Setenv(guardrules.EnvExpiryReport, "")
		rec := &recCertTB{TB: t}
		for _, r := range rows {
			guardrules.CheckExpiry(rec, r)
		}
		return rec.errs
	}
	if errs := run("2026-05-31"); len(errs) != 0 {
		t.Fatalf("a year and a day before NotAfter must pass, got %v", errs)
	}
	errs := run("2026-06-02")
	if len(errs) != 2 {
		t.Fatalf("soon.pem and wrapped.crt are inside 365 days of NotAfter and must fail; long.cer must not: %v", errs)
	}
	for _, e := range errs {
		if strings.Contains(e, "long.cer") {
			t.Errorf("long-lived fixture reported: %s", e)
		}
	}
}
