package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// writeKeyLine writes a one-key trust file for a throwaway public key.
func writeKeyLine(t *testing.T, path, id, validUntil string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	line := id + "=" + trust.EncodePublicKeyBase64(pub)
	if validUntil != "" {
		line += "@" + validUntil
	}
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// testSigner makes a throwaway keypair in memory: the PKCS#8 PEM file the tool signs with and the
// key line a trust file would hold for it.
type testSigner struct {
	pemPath string
	pub     ed25519.PublicKey
}

func newSigner(t *testing.T, dir string) testSigner {
	t.Helper()
	useFixedClock(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "sign.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return testSigner{pemPath: p, pub: pub}
}

func (s testSigner) line(id, validUntil string) string {
	l := id + "=" + trust.EncodePublicKeyBase64(s.pub)
	if validUntil != "" {
		l += "@" + validUntil
	}
	return l
}

// testNow is the fixed issue time every test here runs at; the tool reads it through issueNow, so no
// test decides pass/fail by the calendar.
var testNow = time.Date(2030, time.June, 15, 12, 0, 0, 0, time.UTC)

// useFixedClock makes the tool issue at testNow for the rest of the test.
func useFixedClock(t *testing.T) {
	t.Helper()
	old := issueNow
	issueNow = func() time.Time { return testNow }
	t.Cleanup(func() { issueNow = old })
}

func dayIn(days int) string { return testNow.AddDate(0, 0, days).Format("2006-01-02") }

// stderrOf runs f with os.Stderr captured.
func stderrOf(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	f()
	os.Stderr = old
	_ = w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

// TestLicenseIssue_KeyEnd: the tool learns the key's validity end from the key's own line and refuses
// a licence that outlives it; every way of not learning it is a refusal that names the reason, and no
// token is written.
func TestLicenseIssue_KeyEnd(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir)
	base := func(out string, extra ...string) []string {
		return append([]string{"--licensee", "Proof Ltd", "--features", "airgap_updates", "--deployment-id", "dep-1",
			"--key-id", "license-test", "--sign-key", s.pemPath, "--out", out}, extra...)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	live := write("live.pub", s.line("license-test", dayIn(30))+"\n")
	ended := write("ended.pub", s.line("license-test", dayIn(-1))+"\n")
	undated := write("undated.pub", s.line("license-test", "")+"\n")
	baddate := write("baddate.pub", s.line("license-test", "2090-13-40")+"\n")
	otherID := write("other.pub", s.line("license-other", dayIn(30))+"\n")
	otherKey := write("wrongkey.pub", newSignerLine(t, "license-test", dayIn(30))+"\n")

	for _, tc := range []struct {
		name string
		days string
		args []string
		want string // "" = accepted
	}{
		{"inside the key's life", "29", []string{"--key-file", live}, ""},
		{"outlives the key", "31", []string{"--key-file", live}, "license-test"},
		{"the key line given directly", "29", []string{"--key-line", s.line("license-test", dayIn(30))}, ""},
		{"the key line given directly, outlived", "31", []string{"--key-line", s.line("license-test", dayIn(30))}, "later than the validity end"},
		{"confirmation equal", "29", []string{"--key-file", live, "--key-valid-until", dayIn(30)}, ""},
		{"confirmation differs", "29", []string{"--key-file", live, "--key-valid-until", dayIn(90)}, "differs from the key file"},
		{"confirmation unparsable", "29", []string{"--key-file", live, "--key-valid-until", "soon"}, "--key-valid-until"},
		{"key already ended", "1", []string{"--key-file", ended}, "already past its validity end"},
		{"key line without a date", "29", []string{"--key-file", undated}, "validity end"},
		{"key line with a bad date", "29", []string{"--key-file", baddate}, "line 1"},
		{"key-id not in the file", "29", []string{"--key-file", otherID}, "license-other"},
		{"file absent", "29", []string{"--key-file", filepath.Join(dir, "absent.pub")}, "read key file"},
		{"default file absent", "29", nil, "deploy/trust/license.pub"},
		{"file and line together", "29", []string{"--key-file", live, "--key-line", s.line("license-test", dayIn(30))}, "mutually exclusive"},
		{"private key is not the line's key", "29", []string{"--key-file", otherKey}, "private half"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "tok.lic")
			var err error
			log := stderrOf(t, func() { err = licenseIssue(base(out, append([]string{"--days", tc.days}, tc.args...)...)) })
			_, statErr := os.Stat(out)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if statErr != nil {
					t.Fatalf("no token written: %v", statErr)
				}
				if !strings.Contains(log, "license-test is valid to the end of") || !strings.Contains(log, "days before binaries refuse it") {
					t.Fatalf("stderr lacks the validity end and margin: %q", log)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal mentioning %q", err, tc.want)
			}
			if statErr == nil {
				t.Fatal("a refused licence left a token file")
			}
		})
	}
}

// newSignerLine is a key line for a key that is NOT the signing key.
func newSignerLine(t *testing.T, id, validUntil string) string {
	t.Helper()
	return newSigner(t, t.TempDir()).line(id, validUntil)
}

// TestLicenseIssue_RefusalNamesTheWaysOut: key-id, validity date, requested not_after and both ways out.
func TestLicenseIssue_RefusalNamesTheWaysOut(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir)
	end := dayIn(10)
	err := licenseIssue([]string{"--licensee", "Proof Ltd", "--days", "400", "--key-id", "license-test",
		"--key-line", s.line("license-test", end), "--sign-key", s.pemPath, "--out", filepath.Join(dir, "t.lic")})
	if err == nil {
		t.Fatal("accepted")
	}
	wantNotAfter := dayIn(400)
	for _, want := range []string{"license-test", end, wantNotAfter, "shorter", "successor"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
}

// TestLicenseIssue_AcceptedTokenVerifiesUntilTheKeyEnds: a token the tool signed evaluates as
// granting under a registry built from the same key line.
func TestLicenseIssue_AcceptedTokenVerifiesUntilTheKeyEnds(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir)
	end := dayIn(400)
	out := filepath.Join(dir, "tok.lic")
	if err := licenseIssue([]string{"--licensee", "Proof Ltd", "--features", "airgap_updates", "--deployment-id", "dep-1",
		"--days", "365", "--key-id", "license-test", "--key-line", s.line("license-test", end), "--sign-key", s.pemPath, "--out", out}); err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := trust.ParseKeyFile(trust.PurposeLicense, []byte(s.line("license-test", end)))
	if err != nil {
		t.Fatal(err)
	}
	reg := trust.NewRegistry()
	if err := reg.AddValidUntil(trust.PurposeLicense, ks[0].KeyID, ks[0].PublicKey, ks[0].ValidUntil); err != nil {
		t.Fatal(err)
	}
	if st := licenseverify.Evaluate(string(tok), reg, "dep-1", testNow, 0); !st.HasFeature("airgap_updates") {
		t.Fatalf("state %s (%s), want a granting licence", st.State, st.Reason)
	}
}

// TestLicenseIssue_UnboundStillChecksTheKey: --unbound waives the binding rule only.
func TestLicenseIssue_UnboundStillChecksTheKey(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir)
	args := func(days string) []string {
		return []string{"--unbound", "--licensee", "Proof Ltd", "--features", "airgap_updates", "--days", days, "--key-id", "license-test",
			"--key-line", s.line("license-test", dayIn(30)), "--sign-key", s.pemPath, "--out", filepath.Join(t.TempDir(), "t.lic")}
	}
	var err error
	log := stderrOf(t, func() { err = licenseIssue(args("29")) })
	if err != nil || !strings.Contains(log, "WARNING: --unbound") {
		t.Fatalf("--unbound inside the key's life: err %v, stderr %q", err, log)
	}
	if err := licenseIssue(args("31")); err == nil || !strings.Contains(err.Error(), "later than the validity end") {
		t.Fatalf("--unbound must not skip the key check: %v", err)
	}
}

// TestLicenseIssue_NoKeyEndCheckWaiver: proof and test tokens only; loud; never with an option
// that makes the token look like a real one.
func TestLicenseIssue_NoKeyEndCheckWaiver(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, dir)
	out := func() string { return filepath.Join(t.TempDir(), "t.lic") }
	proof := func(o string, extra ...string) []string {
		return append([]string{"--no-key-end-check", "--unbound", "--licensee", "Proof Ltd", "--features", "airgap_updates",
			"--days", "90", "--key-id", "license-test", "--sign-key", s.pemPath, "--out", o}, extra...)
	}

	// Works without any key line, prints a WARNING, prints no validity end.
	o := out()
	var err error
	log := stderrOf(t, func() { err = licenseIssue(proof(o)) })
	if err != nil {
		t.Fatalf("waiver refused: %v", err)
	}
	if !strings.Contains(log, "WARNING: --no-key-end-check") || strings.Contains(log, "is valid to the end of") {
		t.Fatalf("stderr = %q, want the WARNING and no validity end", log)
	}
	// It works for a token far past any key end, and for an already-expired one (the proof's expired.lic).
	if err := licenseIssue(append(proof(out()), "--days", "9000")); err != nil {
		t.Fatalf("waiver with a long term: %v", err)
	}
	if err := licenseIssue(append(proof(out()), "--days", "-60")); err != nil {
		t.Fatalf("waiver with --days -60: %v", err)
	}

	// Not together with an option that makes the token look like a real one, or that names a key.
	kf := filepath.Join(dir, "license.pub")
	writeKeyLine(t, kf, "license-test", dayIn(30))
	for _, extra := range [][]string{
		{"--deployment-id", "dep-1"},
		{"--key-file", kf},
		{"--key-line", s.line("license-test", dayIn(30))},
		{"--key-valid-until", dayIn(30)},
	} {
		o := out()
		err := licenseIssue(proof(o, extra...))
		if err == nil || !strings.Contains(err.Error(), "--no-key-end-check") {
			t.Fatalf("waiver with %v: err = %v, want a refusal naming --no-key-end-check", extra, err)
		}
		if _, statErr := os.Stat(o); statErr == nil {
			t.Fatalf("waiver with %v wrote a token", extra)
		}
	}

	// Without the waiver the same proof token has no key line to learn the end from.
	noWaiver := []string{"--unbound", "--licensee", "Proof Ltd", "--features", "airgap_updates", "--days", "90", "--key-id", "license-test",
		"--key-file", filepath.Join(dir, "absent.pub"), "--sign-key", s.pemPath, "--out", out()}
	if err := licenseIssue(noWaiver); err == nil || !strings.Contains(err.Error(), "--no-key-end-check") {
		t.Fatalf("no waiver, no key file: err = %v, want a refusal that names the waiver as the proof-token way", err)
	}
}
