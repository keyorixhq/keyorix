package admin

// TLS-DEFAULT-FLIP-1: the default of `admin init` is private-ca for localhost with
// the loopback bind (ADR-126 section 2.2, decision 4), the legacy self-signed
// certificate is written only when asked for, and an existing config keeps
// whatever it has (ADR-126 section 2.8).

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// resetInitCertFlags clears init's certificate flags, which are package globals
// that cobra does not reset between Execute calls, before and after the test.
func resetInitCertFlags(t *testing.T) {
	t.Helper()
	prevCerts, prevDNS, prevDev := initCerts, initTLSDNSNames, initDev
	initCerts, initTLSDNSNames, initDev = certFlags{}, nil, false
	t.Cleanup(func() { initCerts, initTLSDNSNames, initDev = prevCerts, prevDNS, prevDev })
}

func TestInitDefault_NoFlagNoTerminalIsPrivateCAForLocalhost(t *testing.T) {
	var out strings.Builder
	c, defaulted, err := resolveCertChoice(certFlags{}, nil, false, false, false, strings.NewReader(""), &out)
	if err != nil {
		t.Fatalf("no flag, no terminal: %v", err)
	}
	if c == nil {
		t.Fatal("no flag, no terminal: init chose no certificates block (the legacy self-signed certificate); ADR-126 2.2 decision 4 makes it private-ca")
	}
	if !defaulted || c.Mode != config.CertSourcePrivateCA || strings.Join(c.Names, ",") != "localhost" || c.Bind != "" {
		t.Fatalf("the default must be private-ca, names localhost, loopback bind, reported as the default; got %+v defaulted=%v", c, defaulted)
	}
	// decision 2: the root key is exported, never discarded by default; no path is
	// invented, so the server refuses its first start until one is given.
	if c.RootKey != config.CertRootKeyExport || c.ExportPath != "" || c.PassphraseFile != "" {
		t.Fatalf("the default must be root_key export with no export path or passphrase file guessed; got %+v", c)
	}
	if out.Len() != 0 {
		t.Fatalf("nothing is asked without a terminal, got %q", out.String())
	}
}

func TestInitDefault_QuestionOffersNoSelfSignedAnswer(t *testing.T) {
	c, out, err := askWith(t, "0\n0\n0\n", nil)
	if err == nil {
		t.Fatalf("answer 0 must be refused now that the self-signed certificate is not an answer; got %+v", c)
	}
	if strings.Contains(out, "0)") || strings.Contains(out, "self-signed") {
		t.Fatalf("the question still offers the legacy certificate:\n%s", out)
	}
}

func TestInitDefault_SelfSignedOnlyWhenAskedFor(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		var out strings.Builder
		c, defaulted, err := resolveCertChoice(certFlags{mode: "self-signed"}, nil, false, false, interactive, strings.NewReader(""), &out)
		if err != nil || c != nil || defaulted || out.Len() != 0 {
			t.Fatalf("--certificates self-signed (terminal=%v): %+v defaulted=%v out=%q err=%v", interactive, c, defaulted, out.String(), err)
		}
		// With its own names option.
		if c, _, err = resolveCertChoice(certFlags{mode: "self-signed"}, []string{"backend"}, false, false, interactive, strings.NewReader(""), &out); err != nil || c != nil {
			t.Fatalf("--certificates self-signed --tls-dns-name backend (terminal=%v): %+v err=%v", interactive, c, err)
		}
	}
	// The ADR-126 options describe the other sources and are refused with it.
	for _, f := range []certFlags{
		{mode: "self-signed", names: []string{"keyorix.lab.example"}},
		{mode: "self-signed", rootKey: "discard"},
		{mode: "self-signed", proxies: []string{"10.0.0.5"}},
	} {
		if _, _, err := resolveCertChoice(f, nil, false, false, false, strings.NewReader(""), &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "self-signed") {
			t.Fatalf("%+v must be refused naming self-signed, got %v", f, err)
		}
	}
	// An existing config is never changed, with this mode too.
	if _, _, err := resolveCertChoice(certFlags{mode: "self-signed"}, nil, false, true, false, strings.NewReader(""), &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "never changes an existing config") {
		t.Fatalf("--certificates self-signed with an existing config must be refused, got %v", err)
	}
}

// The whole command, no flag and no terminal: the written config declares
// private-ca for localhost and no certificate file is generated.
func TestInitDefault_RunWritesPrivateCAConfig(t *testing.T) {
	resetInitCertFlags(t)
	dir := t.TempDir()
	code, out := runInitIn(t, dir)
	if code != 0 {
		t.Fatalf("admin init exit %d:\n%s", code, out)
	}
	cfg, err := os.ReadFile(filepath.Join(dir, "keyorix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"source: private-ca", "- \"localhost\"", "root_key: export"} {
		if !bytes.Contains(cfg, []byte(want)) {
			t.Errorf("the default config lacks %q:\n%s", want, cfg)
		}
	}
	if bytes.Contains(cfg, []byte("certs/server.crt")) {
		t.Errorf("the default config still names the self-signed certificate file:\n%s", cfg)
	}
	if _, err := os.Stat(filepath.Join(dir, "certs", "server.crt")); !os.IsNotExist(err) {
		t.Errorf("the default generated certs/server.crt (stat err %v)", err)
	}
	for _, want := range []string{"Certificates: private-ca for localhost", "KEYORIX_CA_ROOT_KEY_PASSPHRASE", "--certificates self-signed"} {
		if !strings.Contains(out, want) {
			t.Errorf("init did not print %q:\n%s", want, out)
		}
	}
}

// ADR-126 2.8: an existing config keeps its mode. A legacy config (no
// server.certificates, the self-signed pair, as every earlier release wrote it)
// run through init again without a flag is left byte for byte, and so is its
// certificate: the new default applies only to a config init writes.
func TestInitDefault_ExistingLegacyConfigKeepsItsMode(t *testing.T) {
	resetInitCertFlags(t)
	dir := t.TempDir()
	if code, out := runInitIn(t, dir, "--certificates", "self-signed"); code != 0 {
		t.Fatalf("admin init --certificates self-signed exit %d:\n%s", code, out)
	}
	resetInitCertFlags(t)
	cfg, err := os.ReadFile(filepath.Join(dir, "keyorix.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	crt, err := os.ReadFile(filepath.Join(dir, "certs", "server.crt"))
	if err != nil {
		t.Fatalf("--certificates self-signed wrote no certs/server.crt: %v", err)
	}
	if bytes.Contains(cfg, []byte("certificates:")) || !bytes.Contains(cfg, []byte("certs/server.crt")) {
		t.Fatalf("--certificates self-signed must write the legacy config (the self-signed files, no server.certificates):\n%s", cfg)
	}

	code, out := runInitIn(t, dir)
	if code != 0 {
		t.Fatalf("admin init on the existing config exit %d:\n%s", code, out)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "keyorix.yaml")); !bytes.Equal(got, cfg) {
		t.Fatalf("init changed an existing legacy config:\n%s", out)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "certs", "server.crt")); !bytes.Equal(got, crt) {
		t.Fatalf("init changed the existing certs/server.crt:\n%s", out)
	}
	if strings.Contains(out, "Certificates: private-ca") {
		t.Fatalf("init reported a private-ca choice for an existing config:\n%s", out)
	}
}
