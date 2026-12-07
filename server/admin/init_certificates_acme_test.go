package admin

// init_certificates_acme_test.go: ADR-126 PR-11 item 5. `admin init` answers
// "From the internet at a public domain" (ADR-126 2.2, option 3) with source
// acme: it asks the domain and the e-mail, binds the network on port 443
// (TLS-ALPN-01) and seeds the origins and the passkey identity from the domain.
// `admin tls status` shows the acme source, its directory host and notAfter.

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/internal/acmecert"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func notesText(c *certChoice) string { return strings.Join(c.notes(), "\n") }

// fullBuild makes initAirgap report the full server build, so the question
// flow of option 3 does not depend on the build tags the suite runs under (the
// release-dry-run job runs with -tags noaws,noazure,nogcp, the air-gapped
// profile, where option 3 is refused by design).
func fullBuild(t *testing.T) {
	t.Helper()
	orig := initAirgap
	initAirgap = func() bool { return false }
	t.Cleanup(func() { initAirgap = orig })
}

func TestRenderACME_PublicDomain(t *testing.T) {
	if initAirgap() {
		// The rendered config goes through the real loader, which refuses an empty
		// directory_url (Let's Encrypt) in this profile; TestACME_AirgapBuild
		// asserts that refusal.
		t.Skip("the air-gapped build refuses a public ACME CA by design; TestACME_AirgapBuild covers that")
	}
	c := mustChoice(t, certFlags{mode: "acme", names: []string{"Demo.Keyorix.com"}, acmeEmail: "ops@keyorix.com"})
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	cfg, text := renderAndLoad(t, c) // loads and validates with the real loader
	certs := cfg.Server.Certificates
	if certs.Source != config.CertSourceACME || strings.Join(certs.Names, ",") != "demo.keyorix.com" {
		t.Fatalf("certificates = %+v", certs)
	}
	if certs.ACME.Email != "ops@keyorix.com" || certs.ACME.DirectoryURL != "" {
		t.Fatalf("acme = %+v (empty directory_url means Let's Encrypt)", certs.ACME)
	}
	h := cfg.Server.HTTP
	if h.Port != "443" || h.BindHost() != "0.0.0.0" || !h.TLS.Enabled || h.TLS.CertFile != "" || h.TLS.AutoCert {
		t.Fatalf("a public domain is served on 0.0.0.0:443 with TLS from the ACME source: %+v", h)
	}
	if strings.Contains(text, "certs/server.crt") {
		t.Fatalf("the rendered config still points at a legacy certificate file:\n%s", text)
	}
	if strings.Join(h.AllowedOrigins, ",") != "https://demo.keyorix.com" {
		t.Fatalf("allowed_origins = %v: port 443 is the default, so the origin has no port", h.AllowedOrigins)
	}
	if cfg.WebAuthn.RPID != "demo.keyorix.com" || strings.Join(cfg.WebAuthn.RPOrigins, ",") != "https://demo.keyorix.com" || cfg.WebAuthn.Enabled {
		t.Fatalf("webauthn = %q %v enabled=%v", cfg.WebAuthn.RPID, cfg.WebAuthn.RPOrigins, cfg.WebAuthn.Enabled)
	}
	notes := notesText(c)
	for _, want := range []string{"acme for demo.keyorix.com", "Let's Encrypt", "port 443", "TLS-ALPN-01", "DNS"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}

func TestRenderACME_InternalDirectory(t *testing.T) {
	c := mustChoice(t, certFlags{mode: "acme", names: []string{"keyorix.corp.example"}, acmeDirectory: "https://ca.corp.example/acme/acme/directory"})
	cfg, _ := renderAndLoad(t, c)
	if cfg.Server.Certificates.ACME.DirectoryURL != "https://ca.corp.example/acme/acme/directory" || cfg.Server.Certificates.ACME.Email != "" {
		t.Fatalf("acme = %+v", cfg.Server.Certificates.ACME)
	}
	if !strings.Contains(notesText(c), "ca.corp.example") {
		t.Fatalf("notes do not name the directory host:\n%s", notesText(c))
	}
}

func TestChoiceFromFlags_ACMERefusals(t *testing.T) {
	cases := []struct {
		name  string
		flags certFlags
		want  string
	}{
		{"no domain", certFlags{mode: "acme"}, "--certificates acme needs --name"},
		{"an IP address", certFlags{mode: "acme", names: []string{"203.0.113.7"}}, "domain the ACME certificate is for"},
		{"an IP address beside a domain", certFlags{mode: "acme", names: []string{"demo.keyorix.com", "203.0.113.7"}}, "cannot be in an ACME certificate"},
		{"localhost", certFlags{mode: "acme", names: []string{"localhost"}}, "domain"},
		{"a single label", certFlags{mode: "acme", names: []string{"keyorix"}}, "cannot be in an ACME certificate"},
		{"a wildcard", certFlags{mode: "acme", names: []string{"*.keyorix.com"}}, "wildcard"},
		{"a bad e-mail", certFlags{mode: "acme", names: []string{"demo.keyorix.com"}, acmeEmail: "mailto:ops@keyorix.com"}, "acme.email"},
		{"a cleartext directory", certFlags{mode: "acme", names: []string{"demo.keyorix.com"}, acmeDirectory: "http://ca.corp.example/dir"}, "https URL"},
		{"e-mail without a mode", certFlags{acmeEmail: "ops@keyorix.com"}, "--acme-email needs --certificates"},
		{"e-mail with private-ca", certFlags{mode: "private-ca", acmeEmail: "ops@keyorix.com"}, "--acme-* applies only to --certificates acme"},
		{"directory with byo", certFlags{mode: "byo", names: []string{"a.example"}, byoCert: "c", byoKey: "k", acmeDirectory: "https://ca.example/d"}, "--acme-* applies only to --certificates acme"},
		{"directory with proxy", certFlags{mode: "proxy", proxies: []string{"10.0.0.5"}, acmeDirectory: "https://ca.example/d"}, "--acme-* applies only to --certificates acme"},
		{"root key with acme", certFlags{mode: "acme", names: []string{"demo.keyorix.com"}, rootKey: "discard"}, "private-ca"},
		{"proxy list with acme", certFlags{mode: "acme", names: []string{"demo.keyorix.com"}, proxies: []string{"10.0.0.5"}}, "proxy"},
		{"byo file with acme", certFlags{mode: "acme", names: []string{"demo.keyorix.com"}, byoCert: "c"}, "byo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := choiceFromFlags(tc.flags)
			if err == nil && c != nil {
				err = c.check()
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
}

func TestAsk_Option3AsksDomainAndEmail(t *testing.T) {
	fullBuild(t)
	c, out, err := askWith(t, "3\ndemo.keyorix.com\nops@keyorix.com\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != config.CertSourceACME || strings.Join(c.Names, ",") != "demo.keyorix.com" || c.ACME.Email != "ops@keyorix.com" || c.Bind != "0.0.0.0" {
		t.Fatalf("choice = %+v", c)
	}
	if !strings.Contains(out, "3) From the internet at a public domain") || strings.Contains(out, "not available") {
		t.Fatalf("option 3 is not offered as acme:\n%s", out)
	}
	for _, q := range []string{"Public domain name", "E-mail"} {
		if !strings.Contains(out, q) {
			t.Fatalf("the question %q is not asked:\n%s", q, out)
		}
	}

	if c, _, err = askWith(t, "3\ndemo.keyorix.com\n\n", nil); err != nil || c.ACME.Email != "" {
		t.Fatalf("an empty e-mail answer is allowed (no contact): %+v %v", c, err)
	}
	if _, _, err = askWith(t, "3\n10.0.0.5\nlocalhost\nkeyorix\n", nil); err == nil || !strings.Contains(err.Error(), "ACME") {
		t.Fatalf("three answers no ACME CA can issue for must be refused, got %v", err)
	}
	if _, _, err = askWith(t, "3\ndemo.keyorix.com\nnot-an-address\nops\nmailto:x@y.z\n", nil); err == nil || !strings.Contains(err.Error(), "acme.email") {
		t.Fatalf("three bad e-mail answers must be refused, got %v", err)
	}
}

// TestACME_AirgapBuild: the air-gapped build does not offer option 3 (ADR-126
// 2.2) and refuses --certificates acme towards a public CA; an internal ACME
// directory is accepted.
func TestACME_AirgapBuild(t *testing.T) {
	orig := initAirgap
	initAirgap = func() bool { return true }
	t.Cleanup(func() { initAirgap = orig })

	_, out, err := askWith(t, "3\n", nil)
	if err == nil || !strings.Contains(err.Error(), "air-gapped") {
		t.Fatalf("option 3 in the air-gapped build: err = %v", err)
	}
	if !strings.Contains(out, "3) From the internet at a public domain           -> not in the air-gapped build") {
		t.Fatalf("the question does not mark option 3 absent:\n%s", out)
	}
	if _, err := choiceFromFlags(certFlags{mode: "acme", names: []string{"demo.keyorix.com"}}); err == nil || !strings.Contains(err.Error(), "air-gapped") {
		t.Fatalf("acme towards Let's Encrypt in the air-gapped build: err = %v", err)
	}
	if _, err := choiceFromFlags(certFlags{mode: "acme", names: []string{"keyorix.corp.example"}, acmeDirectory: "https://ca.corp.example/acme/acme/directory"}); err != nil {
		t.Fatalf("an internal ACME directory in the air-gapped build: %v", err)
	}
}

// TestAdminTLSStatus_ACME prints the acme source, its directory host and each
// certificate's notAfter from the database alone (no DEK); before the first
// certificate it says none was obtained yet.
func TestAdminTLSStatus_ACME(t *testing.T) {
	cfg := &config.Config{}
	cfg.Storage.Type = "sqlite"
	cfg.Storage.Database.Path = filepath.Join(t.TempDir(), "keyorix.db")
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Port: "443"}
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{"demo.keyorix.com"}}
	run := func(caPEM bool) (string, error) {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		err := printTLSStatus(cmd, cfg, caPEM)
		return out.String(), err
	}
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeGormDB(db)
	if err := db.AutoMigrate(&models.ACMECacheEntry{}); err != nil {
		t.Fatal(err)
	}

	out, err := run(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Certificate source  acme", "acme-v02.api.letsencrypt.org", "TLS-ALPN-01", "demo.keyorix.com", "no certificate obtained yet"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}

	notAfter := time.Date(2027, 3, 5, 12, 0, 0, 0, time.UTC)
	dir := acmecert.DirectoryID("https://acme-v02.api.letsencrypt.org/directory")
	for _, r := range []models.ACMECacheEntry{
		{DirectoryID: dir, Name: "demo.keyorix.com", DirectoryHost: "acme-v02.api.letsencrypt.org", DataEnc: []byte("sealed"), NotAfter: &notAfter, UpdatedAt: time.Now()},
		{DirectoryID: dir, Name: "acme_account+key", DirectoryHost: "acme-v02.api.letsencrypt.org", DataEnc: []byte("sealed"), UpdatedAt: time.Now()},
		{DirectoryID: acmecert.DirectoryID("https://acme-staging-v02.api.letsencrypt.org/directory"), Name: "demo.keyorix.com",
			DirectoryHost: "acme-staging-v02.api.letsencrypt.org", DataEnc: []byte("sealed"), NotAfter: &notAfter, UpdatedAt: time.Now()},
	} {
		if err := db.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}
	out, err = run(false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "demo.keyorix.com") || !strings.Contains(out, "valid until 2027-03-05T12:00:00Z") {
		t.Fatalf("status does not show the certificate's notAfter:\n%s", out)
	}
	if strings.Contains(out, "acme-staging") || strings.Contains(out, "acme_account") || strings.Contains(out, "no certificate obtained yet") {
		t.Fatalf("status shows another directory's entry or a non-certificate entry:\n%s", out)
	}
	if _, err := run(true); err == nil || !strings.Contains(err.Error(), "--ca-pem") {
		t.Fatalf("--ca-pem with source acme: err = %v", err)
	}
}
