package admin

// init_certificates_test.go: ADR-126 PR-7. `admin init` chooses the server's
// certificate source and names once, and seeds webauthn / allowed_origins from
// the names. Every refusal is tested first: nothing is guessed, nothing is
// written to an existing config, and a wrong answer is an error, not a default.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/configs"
	"github.com/keyorixhq/keyorix/internal/config"
)

func mustChoice(t *testing.T, f certFlags) *certChoice {
	t.Helper()
	c, err := choiceFromFlags(f)
	if err != nil {
		t.Fatalf("choiceFromFlags(%+v): %v", f, err)
	}
	if c == nil {
		t.Fatalf("choiceFromFlags(%+v) returned no choice", f)
	}
	return c
}

// renderAndLoad renders the default template for c, writes it and loads it with
// the real loader and Validate, so a choice that the server would refuse fails here.
func renderAndLoad(t *testing.T, c *certChoice) (*config.Config, string) {
	t.Helper()
	out, err := renderCertConfig(configs.DefaultConfigTemplate, c)
	if err != nil {
		t.Fatalf("renderCertConfig: %v", err)
	}
	dir := t.TempDir()
	t.Chdir(dir) // relative paths in the config resolve against the working directory
	// init generates the metrics token next to the config; Validate reads it.
	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets", "metrics_token"), []byte("test-token-0123456789-0123456789-0123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "keyorix.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("the rendered config does not load: %v\n%s", err, out)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the rendered config does not validate: %v\n%s", err, out)
	}
	return cfg, string(out)
}

func TestChoiceFromFlags_Refusals(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name  string
		flags certFlags
		want  string // a fragment of the plain-words error
	}{
		{"name without a mode", certFlags{names: []string{"keyorix.lab.example"}}, "--name needs --certificates"},
		{"root key without a mode", certFlags{rootKey: "discard"}, "--certificates"},
		{"unknown mode", certFlags{mode: "self-signed"}, "private-ca, byo, proxy"},
		{"acme is not wired yet", certFlags{mode: "acme", names: []string{"keyorix.example.com"}}, "acme is not available"},
		{"private-ca wildcard", certFlags{mode: "private-ca", names: []string{"*.lab.example"}}, "wildcard"},
		{"private-ca bad name", certFlags{mode: "private-ca", names: []string{"not a name"}}, "name"},
		{"private-ca unknown root key", certFlags{mode: "private-ca", names: []string{"localhost"}, rootKey: "keep"}, "export"},
		{"discard with an export path", certFlags{mode: "private-ca", names: []string{"localhost"}, rootKey: "discard", exportPath: "/media/usb/root.key"}, "discard"},
		{"export path inside the data dir is relative", certFlags{mode: "private-ca", names: []string{"localhost"}, exportPath: "root.key"}, "absolute"},
		{"passphrase file is relative", certFlags{mode: "private-ca", names: []string{"localhost"}, passFile: "rel/pass"}, "absolute"},
		{"proxy without proxies", certFlags{mode: "proxy"}, "trusted_proxies"},
		{"proxy with a match-everything network", certFlags{mode: "proxy", proxies: []string{"0.0.0.0/0"}}, "every address"},
		{"proxy with a name", certFlags{mode: "proxy", proxies: []string{"10.0.0.5"}, names: []string{"keyorix.lab.example"}}, "--name"},
		{"byo without files", certFlags{mode: "byo", names: []string{"keyorix.lab.example"}}, "--byo-cert-file"},
		{"byo without names", certFlags{mode: "byo", byoCert: filepath.Join(dir, "c.pem"), byoKey: filepath.Join(dir, "k.pem")}, "--name"},
		{"byo with a root key option", certFlags{mode: "byo", names: []string{"keyorix.lab.example"}, byoCert: "c", byoKey: "k", rootKey: "discard"}, "private-ca"},
		{"private-ca with a proxy list", certFlags{mode: "private-ca", names: []string{"localhost"}, proxies: []string{"10.0.0.5"}}, "proxy"},
		{"private-ca with a byo file", certFlags{mode: "private-ca", names: []string{"localhost"}, byoCert: "c"}, "byo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := choiceFromFlags(tc.flags)
			if err == nil {
				if c != nil {
					err = c.check()
				}
			}
			if err == nil {
				t.Fatalf("expected a refusal naming %q, got none (choice %+v)", tc.want, c)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestChoiceFromFlags_NoFlagsIsNoChoice(t *testing.T) {
	c, err := choiceFromFlags(certFlags{})
	if err != nil || c != nil {
		t.Fatalf("no flags must leave the choice to the question or the default: %+v, %v", c, err)
	}
}

func TestPrivateCAWithoutNames_IsLocalhostLoopbackExport(t *testing.T) {
	c := mustChoice(t, certFlags{mode: "private-ca"})
	if c.Mode != config.CertSourcePrivateCA || strings.Join(c.Names, ",") != "localhost" || c.Bind != "" || c.RootKey != config.CertRootKeyExport {
		t.Fatalf("--certificates private-ca alone = %+v, want names localhost, default (loopback) bind, root_key export", c)
	}
	cfg, _ := renderAndLoad(t, c)
	if cfg.Server.HTTP.BindHost() != config.DefaultBindHost {
		t.Fatalf("private-ca for localhost binds %q, want the loopback default", cfg.Server.HTTP.BindHost())
	}
}

func TestRenderPrivateCA_LAN(t *testing.T) {
	c := mustChoice(t, certFlags{mode: "private-ca", names: []string{"Keyorix.Lab.Example", "10.20.0.5"}, rootKey: "export", exportPath: "/media/usb/keyorix-root.key"})
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	cfg, text := renderAndLoad(t, c)
	certs := cfg.Server.Certificates
	if certs.Source != config.CertSourcePrivateCA || strings.Join(certs.Names, ",") != "keyorix.lab.example,10.20.0.5" {
		t.Fatalf("certificates = %+v", certs)
	}
	if certs.PrivateCA.RootKey != config.CertRootKeyExport || certs.PrivateCA.RootKeyExportPath != "/media/usb/keyorix-root.key" {
		t.Fatalf("private_ca = %+v", certs.PrivateCA)
	}
	if got := cfg.Server.HTTP.BindHost(); got != "0.0.0.0" {
		t.Fatalf("a LAN name must bind the network: host = %q", got)
	}
	if cfg.Server.HTTP.TLS.CertFile != "" || cfg.Server.HTTP.TLS.KeyFile != "" || !cfg.Server.HTTP.TLS.Enabled {
		t.Fatalf("private-ca serves the CA's leaf: tls must be on with no cert_file/key_file, got %+v", cfg.Server.HTTP.TLS)
	}
	if strings.Contains(text, "certs/server.crt") {
		t.Fatalf("the rendered config still points at a legacy certificate file:\n%s", text)
	}
	// Seeding: the names are the one source of origins and the passkey identity.
	wantOrigins := []string{"https://keyorix.lab.example:8080", "https://10.20.0.5:8080"}
	if strings.Join(cfg.Server.HTTP.AllowedOrigins, ",") != strings.Join(wantOrigins, ",") {
		t.Fatalf("allowed_origins = %v, want %v", cfg.Server.HTTP.AllowedOrigins, wantOrigins)
	}
	if cfg.WebAuthn.RPID != "keyorix.lab.example" || strings.Join(cfg.WebAuthn.RPOrigins, ",") != "https://keyorix.lab.example:8080" {
		t.Fatalf("webauthn rp_id/rp_origins = %q %v: an IP is never a passkey identity and only names under the RP ID are origins", cfg.WebAuthn.RPID, cfg.WebAuthn.RPOrigins)
	}
	if cfg.WebAuthn.Enabled {
		t.Fatal("init seeds the passkey identity but must not switch passkeys on")
	}
}

func TestRenderPrivateCA_IPOnlyNamesSeedNoPasskeyIdentity(t *testing.T) {
	cfg, _ := renderAndLoad(t, mustChoice(t, certFlags{mode: "private-ca", names: []string{"10.20.0.5"}, rootKey: "discard"}))
	if cfg.WebAuthn.RPID != "" || len(cfg.WebAuthn.RPOrigins) != 0 {
		t.Fatalf("a passkey cannot be bound to an IP address: rp_id %q origins %v", cfg.WebAuthn.RPID, cfg.WebAuthn.RPOrigins)
	}
	if len(cfg.Server.HTTP.AllowedOrigins) != 1 || cfg.Server.HTTP.AllowedOrigins[0] != "https://10.20.0.5:8080" {
		t.Fatalf("allowed_origins = %v", cfg.Server.HTTP.AllowedOrigins)
	}
}

func TestRenderPrivateCA_IPv6OriginIsBracketed(t *testing.T) {
	cfg, _ := renderAndLoad(t, mustChoice(t, certFlags{mode: "private-ca", names: []string{"fd00::5"}, rootKey: "discard"}))
	if len(cfg.Server.HTTP.AllowedOrigins) != 1 || cfg.Server.HTTP.AllowedOrigins[0] != "https://[fd00::5]:8080" {
		t.Fatalf("allowed_origins = %v", cfg.Server.HTTP.AllowedOrigins)
	}
}

func TestRenderPrivateCA_LoopbackOnlyKeepsTheLoopbackBind(t *testing.T) {
	cfg, _ := renderAndLoad(t, mustChoice(t, certFlags{mode: "private-ca", names: []string{"localhost"}}))
	if cfg.Server.HTTP.BindHost() != config.DefaultBindHost {
		t.Fatalf("names are loopback-only, so the bind must stay loopback: %q", cfg.Server.HTTP.BindHost())
	}
	if cfg.WebAuthn.RPID != "localhost" || len(cfg.WebAuthn.RPOrigins) != 1 || cfg.WebAuthn.RPOrigins[0] != "https://localhost:8080" {
		t.Fatalf("webauthn = %q %v", cfg.WebAuthn.RPID, cfg.WebAuthn.RPOrigins)
	}
}

func TestRenderPrivateCA_DiscardWritesTheExplicitOptIn(t *testing.T) {
	cfg, _ := renderAndLoad(t, mustChoice(t, certFlags{mode: "private-ca", names: []string{"localhost"}, rootKey: "discard"}))
	if cfg.Server.Certificates.PrivateCA.RootKey != config.CertRootKeyDiscard {
		t.Fatalf("root_key = %q, want discard written in the config", cfg.Server.Certificates.PrivateCA.RootKey)
	}
}

func TestRenderPrivateCA_RootKeyDefaultsToExportNotDiscard(t *testing.T) {
	_, text := renderAndLoad(t, mustChoice(t, certFlags{mode: "private-ca"}))
	if !strings.Contains(text, "root_key: export") || strings.Contains(text, "root_key: discard") {
		t.Fatalf("without --root-key private-ca must write root_key: export (never discard):\n%s", text)
	}
}

func TestRenderProxy(t *testing.T) {
	cfg, _ := renderAndLoad(t, mustChoice(t, certFlags{mode: "proxy", proxies: []string{"10.0.0.0/24", "192.0.2.7"}}))
	if cfg.Server.Certificates.Source != config.CertSourceProxy {
		t.Fatalf("source = %q", cfg.Server.Certificates.Source)
	}
	if strings.Join(cfg.Server.HTTP.TrustedProxies, ",") != "10.0.0.0/24,192.0.2.7" {
		t.Fatalf("trusted_proxies = %v", cfg.Server.HTTP.TrustedProxies)
	}
	if cfg.Server.HTTP.TLS.Enabled || cfg.Security.RequireTransportTLS {
		t.Fatalf("the proxy terminates TLS: listener tls %v, require_transport_tls %v", cfg.Server.HTTP.TLS.Enabled, cfg.Security.RequireTransportTLS)
	}
	if cfg.Server.HTTP.BindHost() != "0.0.0.0" {
		t.Fatalf("the proxy must reach the listener: host = %q", cfg.Server.HTTP.BindHost())
	}
	if len(cfg.Server.HTTP.AllowedOrigins) != 0 || cfg.WebAuthn.RPID != "" {
		t.Fatalf("behind a proxy the origins are the proxy's, which init cannot know: origins %v rp_id %q", cfg.Server.HTTP.AllowedOrigins, cfg.WebAuthn.RPID)
	}
}

// testPair writes a certificate and key valid for names (self-signed, also its own
// bundle), for the byo checks.
func testPair(t *testing.T, dir string, names ...string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "byo test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestBYO_ValidatedNowAndRefusedWhenItWouldNotBeServed(t *testing.T) {
	dir := t.TempDir()
	cert, key := testPair(t, dir, "keyorix.lab.example")
	good := certFlags{mode: "byo", names: []string{"keyorix.lab.example"}, byoCert: cert, byoKey: key, byoCA: cert}
	c := mustChoice(t, good)
	if err := c.check(); err != nil {
		t.Fatalf("a valid pair was refused: %v", err)
	}
	cfg, _ := renderAndLoad(t, c)
	if cfg.Server.Certificates.BYO.CertFile != cert || cfg.Server.Certificates.BYO.CABundleFile != cert {
		t.Fatalf("byo = %+v", cfg.Server.Certificates.BYO)
	}

	// A name the certificate does not cover is refused now, not at the first start.
	bad := good
	bad.names = []string{"keyorix.lab.example", "other.lab.example"}
	if err := mustChoice(t, bad).check(); err == nil || !strings.Contains(err.Error(), "other.lab.example") {
		t.Fatalf("a certificate that does not cover every name must be refused naming the name, got %v", err)
	}
	// Not a pair (wrong key).
	_, otherKey := testPair(t, t.TempDir(), "keyorix.lab.example")
	wrong := good
	wrong.byoKey = otherKey
	if err := mustChoice(t, wrong).check(); err == nil {
		t.Fatal("a key that does not match the certificate must be refused")
	}
	// Missing file.
	missing := good
	missing.byoCert = filepath.Join(dir, "nope.crt")
	if err := mustChoice(t, missing).check(); err == nil {
		t.Fatal("a missing certificate file must be refused")
	}
}

func askWith(t *testing.T, answers string, sug []string) (*certChoice, string, error) {
	t.Helper()
	var out strings.Builder
	c, err := askCertChoice(bufio.NewReader(strings.NewReader(answers)), &out, sug)
	return c, out.String(), err
}

func TestAsk_Option1IsLocalhostOnly(t *testing.T) {
	c, out, err := askWith(t, "1\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != config.CertSourcePrivateCA || strings.Join(c.Names, ",") != "localhost" || c.Bind != "" {
		t.Fatalf("choice = %+v", c)
	}
	if !strings.Contains(out, "How will clients reach this server?") {
		t.Fatalf("the question is not shown:\n%s", out)
	}
}

// Option 0 is the explicit way to the legacy self-signed certificate on a terminal:
// no choice, no error, and the question names it as the default of this release.
func TestAsk_Option0KeepsTheSelfSignedCertificate(t *testing.T) {
	c, out, err := askWith(t, "0\n", nil)
	if err != nil || c != nil {
		t.Fatalf("answer 0: choice %+v err %v", c, err)
	}
	if !strings.Contains(out, "0) Keep the self-signed certificate") || !strings.Contains(out, "the default in this release") {
		t.Fatalf("the question does not offer the legacy answer:\n%s", out)
	}
}

func TestAsk_Option2AsksAndOffersNamesButGuessesNone(t *testing.T) {
	c, out, err := askWith(t, "2\nkeyorix.lab.example, 10.20.0.5\n", []string{"host1.lab", "10.20.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Names, ",") != "keyorix.lab.example,10.20.0.5" || c.Bind != "0.0.0.0" {
		t.Fatalf("choice = %+v", c)
	}
	if !strings.Contains(out, "host1.lab") || !strings.Contains(out, "10.20.0.5") {
		t.Fatalf("the machine's name and addresses are offered, not applied:\n%s", out)
	}
	// An empty answer is not "use the suggestion".
	if _, _, err := askWith(t, "2\n\n\n\n", []string{"host1.lab"}); err == nil {
		t.Fatal("an empty names answer must not fall back to the suggested names")
	}
}

func TestAsk_RefusalsAndFailClosedOnEOF(t *testing.T) {
	cases := []struct{ name, answers, want string }{
		{"EOF before an answer", "", "no answer"},
		{"garbage three times", "x\nfoo\n9\n", "0 to 5"},
		{"acme is not available", "3\n", "acme is not available"},
		{"wildcard name", "2\n*.lab.example\n*.lab.example\n*.lab.example\n", "wildcard"},
		{"proxy without addresses", "4\n\n\n\n", "trusted_proxies"},
		{"proxy match-everything", "4\n0.0.0.0/0\n0.0.0.0/0\n0.0.0.0/0\n", "every address"},
		{"byo missing files", "5\n/nonexistent/c.pem\n/nonexistent/k.pem\n\nkeyorix.lab.example\n", "no such file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _, err := askWith(t, tc.answers, nil)
			if err == nil {
				t.Fatalf("expected a refusal naming %q, got choice %+v", tc.want, c)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestAsk_Option4ProxyAndOption5BYO(t *testing.T) {
	c, _, err := askWith(t, "4\n10.0.0.0/24 192.0.2.7\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != config.CertSourceProxy || strings.Join(c.TrustedProxies, ",") != "10.0.0.0/24,192.0.2.7" {
		t.Fatalf("choice = %+v", c)
	}
	dir := t.TempDir()
	cert, key := testPair(t, dir, "keyorix.lab.example")
	c, _, err = askWith(t, "5\n"+cert+"\n"+key+"\n"+cert+"\nkeyorix.lab.example\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != config.CertSourceBYO || c.BYO.CertFile != cert || c.BYO.CABundleFile != cert {
		t.Fatalf("choice = %+v", c)
	}
	// A blank bundle means the system roots, which do not vouch for a self-signed pair.
	if _, _, err = askWith(t, "5\n"+cert+"\n"+key+"\n\nkeyorix.lab.example\n", nil); err == nil || !strings.Contains(err.Error(), "system CA store") {
		t.Fatalf("a certificate no system CA vouches for must be refused now, got %v", err)
	}
}

func TestTemplateAnchorsForCertificateRendering(t *testing.T) {
	// The renderer edits the template text; fail loudly here, not in a customer's
	// init, when the template stops having the lines it edits.
	for _, a := range []string{"\nserver:\n", "    port: \"8080\"\n", "      cert_file: \"certs/server.crt\"", "  require_transport_tls: true"} {
		if !strings.Contains(string(configs.DefaultConfigTemplate), a) {
			t.Fatalf("config template has no %q: renderCertConfig must be updated with it", a)
		}
	}
	if _, err := renderCertConfig([]byte("server:\n"), mustChoice(t, certFlags{mode: "private-ca"})); err == nil {
		t.Fatal("rendering into a template without its anchors must be refused, not produce a half-edited config")
	}
}

func TestResolveCertChoice(t *testing.T) {
	resolve := func(f certFlags, dns []string, dev, keeping, interactive bool, answers string) (*certChoice, bool, string, error) {
		var out strings.Builder
		c, defaulted, err := resolveCertChoice(f, dns, dev, keeping, interactive, strings.NewReader(answers), &out)
		return c, defaulted, out.String(), err
	}

	// No flags, no terminal: the legacy self-signed default (no certificates block)
	// until ADR-126 section 3's verifier matrix passes, reported as the default.
	c, defaulted, out, err := resolve(certFlags{}, nil, false, false, false, "")
	if err != nil || !defaulted || c != nil || out != "" {
		t.Fatalf("no flags, no TTY: %+v defaulted=%v out=%q err=%v", c, defaulted, out, err)
	}
	// No flags on a terminal: the question decides, the default is not used.
	c, defaulted, out, err = resolve(certFlags{}, nil, false, false, true, "4\n10.0.0.5\n")
	if err != nil || defaulted || c.Mode != config.CertSourceProxy || !strings.Contains(out, "How will clients reach this server?") {
		t.Fatalf("TTY: %+v defaulted=%v err=%v\n%s", c, defaulted, err, out)
	}
	// Answer 0 on a terminal keeps the legacy self-signed default: the same result as
	// no flags and no terminal, so README, QUICK_START and quickstart-60s stay right.
	c, defaulted, out, err = resolve(certFlags{}, nil, false, false, true, "0\n")
	if err != nil || !defaulted || c != nil || !strings.Contains(out, "How will clients reach this server?") {
		t.Fatalf("TTY answer 0: %+v defaulted=%v err=%v\n%s", c, defaulted, err, out)
	}
	// Flags win over a terminal: nothing is asked.
	c, _, out, err = resolve(certFlags{mode: "private-ca", names: []string{"localhost"}}, nil, false, false, true, "")
	if err != nil || c.Mode != config.CertSourcePrivateCA || out != "" {
		t.Fatalf("flags on a TTY: %+v out=%q err=%v", c, out, err)
	}
	// A terminal whose input ends: refuse, never default.
	if c, _, _, err = resolve(certFlags{}, nil, false, false, true, ""); err == nil {
		t.Fatalf("input ended before an answer, but init chose %+v", c)
	}
	// --dev writes no certificates block, and refuses a mode.
	if c, _, _, err = resolve(certFlags{}, nil, true, false, true, ""); err != nil || c != nil {
		t.Fatalf("--dev: %+v %v", c, err)
	}
	if _, _, _, err = resolve(certFlags{mode: "private-ca"}, nil, true, false, false, ""); err == nil || !strings.Contains(err.Error(), "--dev") {
		t.Fatalf("--dev with --certificates must be refused naming --dev, got %v", err)
	}
	// An existing config is never changed: no question, no block, flags refused.
	if c, _, out, err = resolve(certFlags{}, nil, false, true, true, ""); err != nil || c != nil || out != "" {
		t.Fatalf("existing config: %+v out=%q %v", c, out, err)
	}
	if _, _, _, err = resolve(certFlags{mode: "proxy", proxies: []string{"10.0.0.5"}}, nil, false, true, false, ""); err == nil || !strings.Contains(err.Error(), "never changes an existing config") {
		t.Fatalf("flags with an existing config must be refused, got %v", err)
	}
	// --tls-dns-name names the legacy self-signed certificate: alone it takes the
	// legacy path (no question, even on a terminal); with --certificates it is refused.
	for _, interactive := range []bool{false, true} {
		if c, _, out, err = resolve(certFlags{}, []string{"backend"}, false, false, interactive, ""); err != nil || c != nil || out != "" {
			t.Fatalf("--tls-dns-name for a new config (terminal=%v): %+v out=%q err=%v", interactive, c, out, err)
		}
	}
	if _, _, _, err = resolve(certFlags{mode: "private-ca"}, []string{"backend"}, false, false, false, ""); err == nil || !strings.Contains(err.Error(), "--tls-dns-name") {
		t.Fatalf("--tls-dns-name with --certificates must be refused, got %v", err)
	}
}

func TestSeededIdentity_OnlyNamesUnderTheRPIDAreOrigins(t *testing.T) {
	c := mustChoice(t, certFlags{mode: "private-ca", names: []string{"keyorix.lab.example", "alias.other.example", "10.0.0.5"}})
	origins, rpID, rpOrigins := c.seededIdentity()
	if rpID != "keyorix.lab.example" || len(rpOrigins) != 1 || rpOrigins[0] != "https://keyorix.lab.example:8080" {
		t.Fatalf("rp_id %q rp_origins %v: a name outside the RP ID can never satisfy a passkey ceremony", rpID, rpOrigins)
	}
	if len(origins) != 3 {
		t.Fatalf("every name is an allowed origin, got %v", origins)
	}
}

func TestRenderedConfigDoesNotMentionTheLegacyLeaf(t *testing.T) {
	for _, f := range []certFlags{
		{mode: "private-ca", names: []string{"keyorix.lab.example"}},
		{mode: "proxy", proxies: []string{"10.0.0.5"}},
	} {
		_, text := renderAndLoad(t, mustChoice(t, f))
		for _, stale := range []string{"certs/server.crt", "certs/server.key"} {
			if strings.Contains(text, stale) {
				t.Errorf("%s config still mentions %q", f.mode, stale)
			}
		}
	}
}
