package servercert

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
)

func findingsOf(r Report, k Kind) []string {
	var out []string
	for _, f := range r.Findings {
		if f.Kind == k {
			out = append(out, f.Text)
		}
	}
	return out
}

func mustContainOne(t *testing.T, lines []string, want string) {
	t.Helper()
	for _, l := range lines {
		if strings.Contains(l, want) {
			return
		}
	}
	t.Fatalf("no line contains %q in %q", want, lines)
}

// TestInspect_BYO: posture and diagnose judge the byo pair exactly as the
// server does at start, and say what to do.
func TestInspect_BYO(t *testing.T) {
	root := newTestCA(t, "Org Root", nil)
	names := []string{"keyorix.lab.example"}

	setup := func(t *testing.T, spec leafSpec) *config.Config {
		dir := t.TempDir()
		der, key := issue(t, root, spec)
		certFile, keyFile := writePair(t, dir, key, der)
		cfg := listenerConfig("", "")
		cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceBYO, Names: names,
			BYO: config.BYOCertConfig{CertFile: certFile, KeyFile: keyFile, CABundleFile: writeBundle(t, dir, root)}}
		return cfg
	}

	t.Run("good pair: source, fingerprint, nothing refused", func(t *testing.T) {
		r := Inspect(setup(t, leafSpec{dns: names}), testBuildDate, testNow)
		if got := findingsOf(r, KindRefused); len(got) != 0 {
			t.Fatalf("refused: %q", got)
		}
		info := findingsOf(r, KindInfo)
		mustContainOne(t, info, "certificate source: byo")
		mustContainOne(t, info, "fingerprint SHA256:")
		mustContainOne(t, info, "days left")
	})
	t.Run("uncovered name is refused with the fix", func(t *testing.T) {
		r := Inspect(setup(t, leafSpec{dns: []string{"other.example"}}), testBuildDate, testNow)
		mustContainOne(t, findingsOf(r, KindRefused), "server.certificates.names also lists keyorix.lab.example")
	})
	t.Run("12 days left: expiring, not refused", func(t *testing.T) {
		r := Inspect(setup(t, leafSpec{dns: names, notBefore: testNow.AddDate(0, -2, 0), notAfter: testNow.AddDate(0, 0, 12)}), testBuildDate, testNow)
		if got := findingsOf(r, KindRefused); len(got) != 0 {
			t.Fatalf("refused: %q", got)
		}
		mustContainOne(t, findingsOf(r, KindExpiring), "expires in 12 days")
	})
	t.Run("missing key file is refused", func(t *testing.T) {
		cfg := setup(t, leafSpec{dns: names})
		cfg.Server.Certificates.BYO.KeyFile += ".absent"
		mustContainOne(t, findingsOf(Inspect(cfg, testBuildDate, testNow), KindRefused), "does not load")
	})
	t.Run("no names is refused", func(t *testing.T) {
		cfg := setup(t, leafSpec{dns: names})
		cfg.Server.Certificates.Names = nil
		mustContainOne(t, findingsOf(Inspect(cfg, testBuildDate, testNow), KindRefused), "server.certificates.names")
	})
}

// TestInspect_Legacy: an absent block is reported as not declared, and the
// certificate checks are advisory only (ADR-126 2.8: informational in release N).
func TestInspect_Legacy(t *testing.T) {
	root := newTestCA(t, "Org Root", nil)
	dir := t.TempDir()
	der, key := issue(t, root, leafSpec{dns: []string{"localhost"}, notBefore: testNow.AddDate(-1, 0, 0), notAfter: testNow.AddDate(0, 0, -3)})
	certFile, keyFile := writePair(t, dir, key, der)
	cfg := listenerConfig(certFile, keyFile)
	cfg.Server.HTTP.Host = "0.0.0.0"

	r := Inspect(cfg, testBuildDate, testNow)
	if r.Source != "" {
		t.Fatalf("source %q, want legacy (empty)", r.Source)
	}
	mustContainOne(t, findingsOf(r, KindInfo), "certificate source not declared")
	if got := append(findingsOf(r, KindRefused), findingsOf(r, KindExpiring)...); len(got) != 0 {
		t.Fatalf("legacy findings must be advisory only, got %q", got)
	}
	adv := findingsOf(r, KindAdvisory)
	mustContainOne(t, adv, "expired on")
	mustContainOne(t, adv, "listens on 0.0.0.0 but its certificate names only localhost")
}

// TestInspect_SourcesNotServedFromTheBlock: proxy terminates TLS elsewhere;
// acme (ADR-126 PR-11) and private-ca are served from memory, so the report
// names the source and lists no file, not the listeners' unused files.
func TestInspect_SourcesNotServedFromTheBlock(t *testing.T) {
	cfg := listenerConfig("", "")
	cfg.Server.HTTP.TLS.Enabled = false
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceProxy}
	r := Inspect(cfg, testBuildDate, testNow)
	mustContainOne(t, findingsOf(r, KindNotChecked), "TLS terminated at proxy: certificate not observable by Keyorix")
	if len(r.Findings) != 1 {
		t.Fatalf("proxy without a TLS listener: %d findings, want 1: %+v", len(r.Findings), r.Findings)
	}

	root := newTestCA(t, "Org Root", nil)
	der, key := issue(t, root, leafSpec{dns: []string{"localhost"}})
	certFile, keyFile := writePair(t, t.TempDir(), key, der)
	acme := listenerConfig(certFile, keyFile)
	acme.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{"keyorix.example.com"},
		ACME: config.ACMECertConfig{DirectoryURL: "https://ca.corp.example/acme/directory"}}
	r = Inspect(acme, testBuildDate, testNow)
	mustContainOne(t, findingsOf(r, KindInfo), "certificate source acme: certificates for keyorix.example.com from ca.corp.example")
	if len(r.Findings) != 1 || len(ServedFiles(acme)) != 0 {
		t.Fatalf("acme lists the listener files: findings %+v, served %+v", r.Findings, ServedFiles(acme))
	}

	cfg = listenerConfig(certFile, keyFile)
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"keyorix.lab.example"}}
	r = Inspect(cfg, testBuildDate, testNow)
	mustContainOne(t, findingsOf(r, KindInfo), "certificate source private-ca")
	if len(r.Findings) != 1 || len(ServedFiles(cfg)) != 0 {
		t.Fatalf("private-ca: the listener files are not served and not judged: %+v, served %+v", r.Findings, ServedFiles(cfg))
	}
}

// TestServedFiles: which files the listeners serve from disk, once each.
func TestServedFiles(t *testing.T) {
	cfg := listenerConfig("a.crt", "a.key")
	cfg.Server.GRPC.Enabled, cfg.Server.GRPC.TLS.Enabled = true, true
	cfg.Server.GRPC.TLS.CertFile = "a.crt"
	if got := ServedFiles(cfg); len(got) != 1 || got[0].CertFile != "a.crt" || got[0].Listeners != "HTTP, gRPC" {
		t.Fatalf("legacy shared file: %+v", got)
	}
	cfg.Server.GRPC.TLS.CertFile = "b.crt"
	if got := ServedFiles(cfg); len(got) != 2 {
		t.Fatalf("legacy two files: %+v", got)
	}
	cfg.Server.HTTP.TLS.AutoCert = true
	if got := ServedFiles(cfg); len(got) != 1 || got[0].CertFile != "b.crt" {
		t.Fatalf("auto_cert listener has no file: %+v", got)
	}
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceBYO, BYO: config.BYOCertConfig{CertFile: "byo.crt", KeyFile: "byo.key"}}
	cfg.Server.HTTP.TLS.AutoCert = false
	if got := ServedFiles(cfg); len(got) != 1 || got[0].CertFile != "byo.crt" || got[0].Listeners != "HTTP, gRPC" {
		t.Fatalf("byo: %+v", got)
	}
}

// TestInspect_BYOMatchesWhatTheServerDoes: posture and diagnose report a
// refusal exactly when the server would refuse (INV-SERVERCERT-byo-one-rule):
// no TLS listener means the pair is never loaded, so a bad pair is not a
// refusal; auto_cert on the HTTP listener under byo is refused at start, so it
// is reported even with a good pair.
func TestInspect_BYOMatchesWhatTheServerDoes(t *testing.T) {
	root := newTestCA(t, "Org Root", nil)
	names := []string{"keyorix.lab.example"}
	setup := func(t *testing.T, spec leafSpec) *config.Config {
		dir := t.TempDir()
		der, key := issue(t, root, spec)
		certFile, keyFile := writePair(t, dir, key, der)
		cfg := listenerConfig("", "")
		cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceBYO, Names: names,
			BYO: config.BYOCertConfig{CertFile: certFile, KeyFile: keyFile, CABundleFile: writeBundle(t, dir, root)}}
		return cfg
	}

	t.Run("no TLS listener: a bad pair is not a refusal", func(t *testing.T) {
		cfg := setup(t, leafSpec{cn: "cnonly"})
		cfg.Server.HTTP.TLS.Enabled = false
		r := Inspect(cfg, testBuildDate, testNow)
		if got := findingsOf(r, KindRefused); len(got) != 0 {
			t.Fatalf("the server never loads the pair without a TLS listener, yet refused: %q", got)
		}
		mustContainOne(t, findingsOf(r, KindInfo), "not served or checked")
	})
	t.Run("byo with HTTP auto_cert is refused", func(t *testing.T) {
		cfg := setup(t, leafSpec{dns: names})
		cfg.Server.HTTP.TLS.AutoCert = true
		mustContainOne(t, findingsOf(Inspect(cfg, testBuildDate, testNow), KindRefused), "auto_cert is on but server.certificates.source is byo")
	})
}

// TestReadFirstCert_Bounded: a FIFO is refused without blocking and an
// oversized file is refused, like tlsreload's reads.
func TestReadFirstCert_Bounded(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "cert.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadFirstCert(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO must be refused")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFirstCert blocked on a FIFO")
	}

	big := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(big, make([]byte, maxBundleSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFirstCert(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("an oversized file must be refused, got %v", err)
	}
}
