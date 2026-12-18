package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// Every key here is generated in memory for the test; a key file is written only into t.TempDir().

var testNow = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

const (
	validUntil   = "2028-06-30"
	expiredUntil = "2027-02-28" // the day before testNow
)

type testKey struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newKey(t *testing.T, id string) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{id: id, pub: pub, priv: priv}
}

// line is the key's deploy/trust line; until "" leaves the validity end out.
func (k testKey) line(until string) string {
	s := k.id + "=" + base64.StdEncoding.EncodeToString(k.pub)
	if until != "" {
		s += "@" + until
	}
	return s
}

type entry struct {
	k     testKey
	until string
}

// newTestEnv builds an env whose embedded lists are the given entries and whose verifier registry
// trusts the same keys, as build.sh makes them.
func newTestEnv(t *testing.T, update, license []entry) *env {
	t.Helper()
	reg := trust.NewRegistry()
	spec := func(p trust.Purpose, es []entry) string {
		var lines []string
		for _, e := range es {
			if err := reg.Add(p, e.k.id, e.k.pub); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, e.k.line(e.until))
		}
		return strings.Join(lines, ",")
	}
	a, err := newAnchors(spec(trust.PurposeUpdate, update), spec(trust.PurposeLicense, license), reg)
	if err != nil {
		t.Fatal(err)
	}
	return &env{anchors: a, commit: "0123abc", now: func() time.Time { return testNow }, log: io.Discard}
}

// independentRegistry trusts the given keys afresh, so a check of the output does not reuse the
// tool's own registry.
func independentRegistry(t *testing.T, p trust.Purpose, ks ...testKey) *trust.KeyRegistry {
	t.Helper()
	reg := trust.NewRegistry()
	for _, k := range ks {
		if err := reg.Add(p, k.id, k.pub); err != nil {
			t.Fatal(err)
		}
	}
	return reg
}

func writeKeyFile(t *testing.T, priv ed25519.PrivateKey, mode os.FileMode) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "signing.private.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// releaseDir writes two release files and their checksums.txt (sha256sum format) and returns the
// directory and the SHA-256 of checksums.txt.
func releaseDir(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{"keyorix-linux-amd64": "cli binary", "keyorix-server-linux-amd64": "server binary"}
	var sums strings.Builder
	for _, name := range []string{"keyorix-linux-amd64", "keyorix-server-linux-amd64"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(files[name]), 0o644); err != nil {
			t.Fatal(err)
		}
		sums.WriteString(sha([]byte(files[name])) + "  " + name + "\n")
	}
	return dir, writeChecksums(t, dir, sums.String())
}

func writeChecksums(t *testing.T, dir, text string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, checksumsName), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return sha([]byte(text))
}

func mustNotExist(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists after a refusal (err %v)", p, err)
	}
}

// onlyEntries fails unless dir holds exactly the named entries (no temporary file left behind).
func onlyEntries(t *testing.T, dir string, names ...string) {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range des {
		got = append(got, d.Name())
	}
	if strings.Join(got, ",") != strings.Join(names, ",") {
		t.Fatalf("%s holds %v, want %v", dir, got, names)
	}
}

func wantErr(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want one containing %q", substr)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("error %q does not contain %q", err, substr)
	}
}

func TestBundle_SignsVerifiesAndWrites(t *testing.T) {
	upd := newKey(t, "update-2026")
	e := newTestEnv(t, []entry{{upd, validUntil}}, nil)
	src, sumsSHA := releaseDir(t)
	outDir := t.TempDir()
	out := filepath.Join(outDir, "keyorix-v1.2.3.bundle")
	if err := e.signBundle(writeKeyFile(t, upd.priv, 0o600), upd.id, src, sumsSHA, "v1.2.3", "v1.2.0", out); err != nil {
		t.Fatal(err)
	}
	onlyEntries(t, outDir, "keyorix-v1.2.3.bundle")
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("bundle mode %04o, want 0644", fi.Mode().Perm())
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	m, err := bundleverify.Verify(f, independentRegistry(t, trust.PurposeUpdate, upd))
	if err != nil {
		t.Fatalf("the written bundle does not verify: %v", err)
	}
	if m.KeyID != upd.id || m.Version != "v1.2.3" || m.MinUpgradeFrom != "v1.2.0" || len(m.Components) != 3 {
		t.Fatalf("manifest %+v", m)
	}
}

// TestBundle_RefusesKeys covers the key checks: wrong key-id for the key, a key in no line, an
// unknown key-id, a key-id of the other purpose, an expired line, an undated line, no key
// embedded, and a verifier registry that disagrees with the lines. Nothing is written.
func TestBundle_RefusesKeys(t *testing.T) {
	a, b, c := newKey(t, "update-a"), newKey(t, "update-b"), newKey(t, "update-c")
	lic := newKey(t, "license-a")
	cases := []struct {
		name    string
		update  []entry
		license []entry
		priv    ed25519.PrivateKey
		keyID   string
		want    string
	}{
		{"wrong key-id for the key", []entry{{a, validUntil}, {b, validUntil}}, nil, a.priv, "update-b", `the key file is the private half of key-id "update-a" (update), not of "update-b"`},
		{"key not in the list", []entry{{a, validUntil}}, nil, c.priv, "update-a", "nor of any other committed line"},
		{"key-id not in the list", []entry{{a, validUntil}}, nil, a.priv, "update-x", `key-id "update-x" is not a line of deploy/trust/update.pub at commit 0123abc (its key-ids: update-a)`},
		{"license key-id", []entry{{a, validUntil}}, []entry{{lic, validUntil}}, lic.priv, "license-a", `key-id "license-a" is a license key`},
		{"license key under an update key-id", []entry{{a, validUntil}}, []entry{{lic, validUntil}}, lic.priv, "update-a", `the key file is the private half of key-id "license-a" (license), not of "update-a"`},
		{"expired key", []entry{{a, expiredUntil}}, nil, a.priv, "update-a", `key-id "update-a" was trusted until the end of 2027-02-28 UTC`},
		{"undated line", []entry{{a, ""}}, nil, a.priv, "update-a", "has no validity end"},
		{"no update key embedded", nil, []entry{{lic, validUntil}}, a.priv, "update-a", "embeds no update key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, tc.update, tc.license)
			src, sumsSHA := releaseDir(t)
			out := filepath.Join(t.TempDir(), "out.bundle")
			wantErr(t, e.signBundle(writeKeyFile(t, tc.priv, 0o600), tc.keyID, src, sumsSHA, "v1.2.3", "", out), tc.want)
			mustNotExist(t, out)
		})
	}
	t.Run("expires at 00:00 UTC the day after", func(t *testing.T) {
		e := newTestEnv(t, []entry{{a, "2027-03-01"}}, nil)
		if _, err := e.checkKey(trust.PurposeUpdate, a.id, a.priv); err != nil {
			t.Fatalf("on its last day: %v", err)
		}
		e.now = func() time.Time { return time.Date(2027, 3, 2, 0, 0, 0, 0, time.UTC) }
		_, err := e.checkKey(trust.PurposeUpdate, a.id, a.priv)
		wantErr(t, err, "was trusted until the end of 2027-03-01 UTC")
	})
	t.Run("verifier registry disagrees with the line", func(t *testing.T) {
		e := newTestEnv(t, []entry{{a, validUntil}}, nil)
		e.anchors.reg = independentRegistry(t, trust.PurposeUpdate, testKey{id: a.id, pub: b.pub})
		_, err := e.checkKey(trust.PurposeUpdate, a.id, a.priv)
		wantErr(t, err, `pkg/trust refuses the key for "update-a"`)
	})
}

func TestNewAnchors_RefusesListsTheRegistryDoesNotHold(t *testing.T) {
	a := newKey(t, "update-a")
	_, err := newAnchors(a.line(validUntil), "", trust.NewRegistry())
	wantErr(t, err, "the binary was not built with build.sh")
	reg := independentRegistry(t, trust.PurposeUpdate, a)
	_, err = newAnchors("", "", reg)
	wantErr(t, err, "the binary was not built with build.sh")
}

// TestBundle_RefusesEditedChecksums: checksums.txt must be the recorded one and must pin every
// file of --src with the hash that gets signed.
func TestBundle_RefusesEditedChecksums(t *testing.T) {
	upd := newKey(t, "update-2026")
	cases := []struct {
		name string
		edit func(t *testing.T, src, sumsSHA string) string // returns the SHA-256 to pass
		want string
	}{
		{"a hash in checksums.txt edited", func(t *testing.T, src, _ string) string {
			b, _ := os.ReadFile(filepath.Join(src, checksumsName))
			return writeChecksums(t, src, strings.Replace(string(b), sha([]byte("cli binary")), sha([]byte("evil binary")), 1))
		}, "keyorix-linux-amd64 has sha256 " + sha([]byte("cli binary")) + ", but checksums.txt lists " + sha([]byte("evil binary"))},
		{"checksums.txt edited after it was recorded", func(t *testing.T, src, sumsSHA string) string {
			b, _ := os.ReadFile(filepath.Join(src, checksumsName))
			writeChecksums(t, src, string(b)+sha([]byte("x"))+"  extra\n")
			return sumsSHA
		}, "not the " + "%s" + " recorded from the verified release"},
		{"a release file replaced", func(t *testing.T, src, sumsSHA string) string {
			if err := os.WriteFile(filepath.Join(src, "keyorix-linux-amd64"), []byte("evil binary"), 0o644); err != nil {
				t.Fatal(err)
			}
			return sumsSHA
		}, "keyorix-linux-amd64 has sha256 " + sha([]byte("evil binary")) + ", but checksums.txt lists"},
		{"an unlisted file", func(t *testing.T, src, sumsSHA string) string {
			if err := os.WriteFile(filepath.Join(src, "extra.sh"), []byte("#!/bin/sh"), 0o644); err != nil {
				t.Fatal(err)
			}
			return sumsSHA
		}, "extra.sh is in"},
		{"a name listed twice", func(t *testing.T, src, _ string) string {
			b, _ := os.ReadFile(filepath.Join(src, checksumsName))
			first, _, _ := strings.Cut(string(b), "\n")
			return writeChecksums(t, src, string(b)+first+"\n")
		}, "a second time"},
		{"a malformed line", func(t *testing.T, src, _ string) string {
			b, _ := os.ReadFile(filepath.Join(src, checksumsName))
			return writeChecksums(t, src, string(b)+"not a checksum line\n")
		}, "line 3 is not"},
		{"a path in a name", func(t *testing.T, src, _ string) string {
			b, _ := os.ReadFile(filepath.Join(src, checksumsName))
			return writeChecksums(t, src, string(b)+sha([]byte("x"))+"  ../x\n")
		}, "line 3 is not"},
		{"no checksums.txt", func(t *testing.T, src, sumsSHA string) string {
			if err := os.Remove(filepath.Join(src, checksumsName)); err != nil {
				t.Fatal(err)
			}
			return sumsSHA
		}, "has no checksums.txt"},
		{"a recorded hash that is not hex", func(t *testing.T, _, _ string) string { return "abc" }, "must be 64 hex digits"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, []entry{{upd, validUntil}}, nil)
			src, sumsSHA := releaseDir(t)
			pass := tc.edit(t, src, sumsSHA)
			want := strings.Replace(tc.want, "%s", sumsSHA, 1)
			out := filepath.Join(t.TempDir(), "out.bundle")
			wantErr(t, e.signBundle(writeKeyFile(t, upd.priv, 0o600), upd.id, src, pass, "v1.2.3", "", out), want)
			mustNotExist(t, out)
		})
	}
}

func TestBundle_ChecksumsSignatureFilesAndAbsentFilesAllowed(t *testing.T) {
	upd := newKey(t, "update-2026")
	e := newTestEnv(t, []entry{{upd, validUntil}}, nil)
	src, _ := releaseDir(t)
	b, _ := os.ReadFile(filepath.Join(src, checksumsName))
	sumsSHA := writeChecksums(t, src, string(b)+sha([]byte("darwin"))+"  keyorix-darwin-arm64\n")
	for _, n := range []string{"checksums.txt.sig", "checksums.txt.pem"} {
		if err := os.WriteFile(filepath.Join(src, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var log bytes.Buffer
	e.log = &log
	out := filepath.Join(t.TempDir(), "out.bundle")
	if err := e.signBundle(writeKeyFile(t, upd.priv, 0o600), upd.id, src, strings.ToUpper(sumsSHA), "v1.2.3", "", out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "1 listed files are not in this bundle") {
		t.Fatalf("log does not count the absent file:\n%s", log.String())
	}
}

func TestBundle_RefusesOutInsideSrc(t *testing.T) {
	upd := newKey(t, "update-2026")
	e := newTestEnv(t, []entry{{upd, validUntil}}, nil)
	src, sumsSHA := releaseDir(t)
	wantErr(t, e.signBundle(writeKeyFile(t, upd.priv, 0o600), upd.id, src, sumsSHA, "v1.2.3", "", filepath.Join(src, "x.bundle")), "is inside --src")
}

func TestPublishVerified_FailedVerificationWritesNothing(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	err := publishVerified(out, 0o644,
		func(w io.Writer) error { _, err := io.WriteString(w, "signed bytes"); return err },
		func(*os.File) error { return errors.New("bad signature") })
	wantErr(t, err, "the output did not verify, nothing written: bad signature")
	onlyEntries(t, dir)
}

func TestPublishVerified_NeverReplacesAFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(out, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := publishVerified(out, 0o644,
		func(w io.Writer) error { _, err := io.WriteString(w, "new"); return err },
		func(*os.File) error { return nil })
	wantErr(t, err, "an existing file is never replaced")
	if b, _ := os.ReadFile(out); string(b) != "old" {
		t.Fatalf("out was replaced: %q", b)
	}
	onlyEntries(t, dir, "out")
}

func TestLicense_SignsVerifiesAndWrites(t *testing.T) {
	lic := newKey(t, "license-2026")
	e := newTestEnv(t, nil, []entry{{lic, validUntil}})
	out := filepath.Join(t.TempDir(), "acme.token")
	terms := licenseverify.License{Licensee: "Acme", Plan: "p", Features: []string{"airgap_updates"}, DeploymentID: "dep-1", MaxSeats: 5, KeyID: lic.id, NotAfter: endOfDay(time.Date(2028, 1, 31, 0, 0, 0, 0, time.UTC))}
	if err := e.signLicense(writeKeyFile(t, lic.priv, 0o600), terms, out); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("token mode %04o, want 0600", fi.Mode().Perm())
	}
	tok, _ := os.ReadFile(out)
	st := licenseverify.Evaluate(string(tok), independentRegistry(t, trust.PurposeLicense, lic), "dep-1", testNow, 0)
	if st.State != licenseverify.StateActive || st.Licensee != "Acme" || !st.HasFeature("airgap_updates") ||
		st.NotAfter.Format(time.RFC3339) != "2028-01-31T23:59:59Z" {
		t.Fatalf("status %+v", st)
	}
}

func TestLicense_Refusals(t *testing.T) {
	lic, upd := newKey(t, "license-2026"), newKey(t, "update-2026")
	day := func(s string) time.Time {
		d, err := time.Parse(dateLayout, s)
		if err != nil {
			t.Fatal(err)
		}
		return endOfDay(d)
	}
	cases := []struct {
		name     string
		until    string
		priv     ed25519.PrivateKey
		keyID    string
		notAfter time.Time
		want     string
	}{
		{"not_after beyond the key's validity end", validUntil, lic.priv, lic.id, day("2028-07-01"), `is after the end of 2028-06-30, the validity end of key-id "license-2026"`},
		{"not_after in the past", validUntil, lic.priv, lic.id, day("2027-02-28"), "is not in the future"},
		{"expired key", expiredUntil, lic.priv, lic.id, day("2027-12-31"), "was trusted until the end of 2027-02-28 UTC"},
		{"update key-id", validUntil, upd.priv, upd.id, day("2027-12-31"), `key-id "update-2026" is a update key`},
		{"wrong key for the key-id", validUntil, upd.priv, lic.id, day("2027-12-31"), `the key file is the private half of key-id "update-2026" (update), not of "license-2026"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, []entry{{upd, validUntil}}, []entry{{lic, tc.until}})
			out := filepath.Join(t.TempDir(), "x.token")
			terms := licenseverify.License{Licensee: "Acme", KeyID: tc.keyID, NotAfter: tc.notAfter}
			wantErr(t, e.signLicense(writeKeyFile(t, tc.priv, 0o600), terms, out), tc.want)
			mustNotExist(t, out)
		})
	}
	t.Run("features without a deployment, before the key is read", func(t *testing.T) {
		e := newTestEnv(t, nil, []entry{{lic, validUntil}})
		out := filepath.Join(t.TempDir(), "x.token")
		terms := licenseverify.License{Licensee: "Acme", KeyID: lic.id, Features: []string{"airgap_updates"}, NotAfter: day("2027-12-31")}
		wantErr(t, e.signLicense(filepath.Join(t.TempDir(), "absent.pem"), terms, out), "must be bound to a deployment")
		mustNotExist(t, out)
	})
	t.Run("not_after on the key's last day", func(t *testing.T) {
		e := newTestEnv(t, nil, []entry{{lic, validUntil}})
		terms := licenseverify.License{Licensee: "Acme", KeyID: lic.id, NotAfter: day(validUntil)}
		if err := e.signLicense(writeKeyFile(t, lic.priv, 0o600), terms, filepath.Join(t.TempDir(), "x.token")); err != nil {
			t.Fatal(err)
		}
	})
}

// TestReadKeyFile_Refusals: a key file open to group or others, a link, a directory or not a
// PKCS#8 Ed25519 PEM is refused, and no refusal repeats the file's content.
func TestReadKeyFile_Refusals(t *testing.T) {
	k := newKey(t, "update-a")
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o606, 0o601, 0o610} {
		p := writeKeyFile(t, k.priv, mode)
		_, err := readKeyFile(p)
		wantErr(t, err, "is open to group or others")
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		got, err := readKeyFile(writeKeyFile(t, k.priv, mode))
		if err != nil || !got.Equal(k.priv) {
			t.Fatalf("mode %04o: %v", mode, err)
		}
	}
	link := filepath.Join(t.TempDir(), "link.pem")
	if err := os.Symlink(writeKeyFile(t, k.priv, 0o600), link); err != nil {
		t.Fatal(err)
	}
	_, err := readKeyFile(link)
	wantErr(t, err, "is a symbolic link")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = readKeyFile(dir)
	wantErr(t, err, "is not a regular file")
	_, err = readKeyFile("")
	wantErr(t, err, "--key FILE is required")

	secretish := "MC4CAQAwBQYDK2VwBCIEIDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEAD"
	for name, body := range map[string]string{
		"no PEM":    secretish + "\n",
		"encrypted": "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + secretish + "\n-----END ENCRYPTED PRIVATE KEY-----\n",
		"bad DER":   "-----BEGIN PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString([]byte("not der "+secretish)) + "\n-----END PRIVATE KEY-----\n",
		"too large": strings.Repeat(secretish, maxKeyFileBytes/len(secretish)+2),
	} {
		p := filepath.Join(t.TempDir(), "k.pem")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := readKeyFile(p)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if strings.Contains(err.Error(), secretish[10:30]) {
			t.Fatalf("%s: the error repeats the file content: %v", name, err)
		}
	}
}

// TestProbes_MatchTheRCGateContract: the probes are the files scripts/release/readbackkeys probes
// verifies: <id>.bundle signed by the update key, <id>.token naming key_id <id>, in force and
// granting nothing.
func TestProbes_MatchTheRCGateContract(t *testing.T) {
	upd, lic := newKey(t, "update-2026"), newKey(t, "license-2026")
	e := newTestEnv(t, []entry{{upd, validUntil}}, []entry{{lic, validUntil}})
	dir := t.TempDir()
	if err := e.probeCmd([]string{"--purpose", "update", "--key", writeKeyFile(t, upd.priv, 0o600), "--key-id", upd.id, "--out-dir", dir}); err != nil {
		t.Fatal(err)
	}
	if err := e.probeCmd([]string{"--purpose", "license", "--key", writeKeyFile(t, lic.priv, 0o600), "--key-id", lic.id, "--out-dir", dir}); err != nil {
		t.Fatal(err)
	}
	onlyEntries(t, dir, "license-2026.token", "update-2026.bundle")

	f, err := os.Open(filepath.Join(dir, "update-2026.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	m, err := bundleverify.Verify(f, independentRegistry(t, trust.PurposeUpdate, upd))
	if err != nil || m.KeyID != upd.id || len(m.Components) != 1 || m.Components[0].Path != "PROBE.txt" {
		t.Fatalf("probe bundle: %+v, %v", m, err)
	}

	tok, err := os.ReadFile(filepath.Join(dir, "license-2026.token"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _, _ := strings.Cut(strings.TrimSpace(string(tok)), ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	var named struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal(raw, &named); err != nil || named.KeyID != lic.id {
		t.Fatalf("token key_id %q (%v), want %q", named.KeyID, err, lic.id)
	}
	st := licenseverify.Evaluate(string(tok), independentRegistry(t, trust.PurposeLicense, lic), "", testNow, 0)
	if !st.Grants() || len(st.Features) != 0 || st.Licensee != probeLicensee || st.NotAfter.Format(time.RFC3339) != validUntil+"T23:59:59Z" {
		t.Fatalf("probe token status %+v", st)
	}

	t.Run("a probe for a key that is not its line is refused", func(t *testing.T) {
		other := newKey(t, "x")
		d := t.TempDir()
		err := e.probeCmd([]string{"--purpose", "license", "--key", writeKeyFile(t, other.priv, 0o600), "--key-id", lic.id, "--out-dir", d})
		wantErr(t, err, "nor of any other committed line")
		onlyEntries(t, d)
	})
}

// TestRun_RefusesToSignWithoutACommit: a test binary carries no version control information, as a
// plain `go build` outside a checkout would; it may list keys but must not sign.
func TestRun_RefusesToSignWithoutACommit(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"probe", "--purpose", "update", "--key", "k", "--key-id", "update-a", "--out-dir", t.TempDir()}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1; stderr %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "refusing to sign: built without version control information") {
		t.Fatalf("stderr %q", stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"keys"}, &stdout, &stderr); code != 0 {
		t.Fatalf("keys exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "update\t(no key:") {
		t.Fatalf("keys output %q", stdout.String())
	}
}
