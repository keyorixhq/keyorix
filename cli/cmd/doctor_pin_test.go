package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient/testpki"
)

// ADR-126 2.11: `keyorix doctor`'s tls check says in plain words what is wrong and what to
// type: an untrusted CA (with its fingerprint, to compare, and the two ways to trust it), a
// changed pinned CA, and a certificate for other names.

func TestDoctor_TLS_UntrustedPrivateCA(t *testing.T) {
	p := testpki.New(t, "kx", "127.0.0.1")
	srv, _ := privateCAServer(t, p)
	useServer(t, srv.URL, "tok")

	c := runDoctorReport(t).check(t, "tls")
	if c.Status != doctorFail {
		t.Fatalf("tls: %+v", c)
	}
	for _, want := range []string{"not trusted on this machine", testpki.Fingerprint(p.Root.Raw), "compare"} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, c.Detail)
		}
	}
	for _, want := range []string{"keyorix login --ca-fingerprint <fingerprint>", "ca_file"} {
		if !strings.Contains(c.NextStep, want) {
			t.Errorf("next step lacks %q: %s", want, c.NextStep)
		}
	}
	assertNoAcceptWording(t, c.Detail+" "+c.NextStep)
}

func TestDoctor_TLS_PinnedCA(t *testing.T) {
	store := isolatePinCLI(t)
	p := testpki.New(t, "kx", "127.0.0.1")
	rotated := testpki.New(t, "kx-r2", "127.0.0.1")
	srv, _ := privateCAServer(t, p)
	if _, err := runLoginCLI(t, "login", "--server", srv.URL, "--ca-fingerprint", testpki.Fingerprint(p.Root.Raw), "--username", "admin"); err != nil {
		t.Fatal(err)
	}

	rep := runDoctorReport(t)
	if c := rep.check(t, "config"); c.Status != doctorPass || !strings.Contains(c.Detail, "pinned at login") {
		t.Fatalf("config: %+v", c)
	}
	if c := rep.check(t, "tls"); c.Status != doctorPass || !strings.Contains(c.Detail, "the CA pinned at login ("+testpki.Fingerprint(p.Root.Raw)+")") {
		t.Fatalf("tls with a good pin: %+v", c)
	}

	srv.Use(rotated)
	srv.CloseClientConnections()
	c := runDoctorReport(t).check(t, "tls")
	if c.Status != doctorFail {
		t.Fatalf("tls after a CA change: %+v", c)
	}
	for _, want := range []string{"CA changed", "rotation or an attack", testpki.Fingerprint(p.Root.Raw), testpki.Fingerprint(rotated.Root.Raw)} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, c.Detail)
		}
	}
	if !strings.Contains(c.NextStep, "keyorix login --ca-fingerprint <new fingerprint>") {
		t.Errorf("next step: %s", c.NextStep)
	}
	assertNoAcceptWording(t, c.Detail+" "+c.NextStep)

	// A pin file changed on disk is a config failure, not a trusted CA.
	creds, _ := store.Load()
	if err := os.WriteFile(creds.CAFile, rotated.RootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := runDoctorReport(t).check(t, "config"); c.Status != doctorFail || !strings.Contains(c.Detail, "no longer holds") {
		t.Fatalf("config with a swapped pin file: %+v", c)
	}
}

func TestDoctor_TLS_WrongName(t *testing.T) {
	p := testpki.New(t, "kx", "keyorix.lab.example")
	srv, _ := privateCAServer(t, p)
	useServer(t, srv.URL, "tok")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, p.RootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYORIX_CA_FILE", ca)

	c := runDoctorReport(t).check(t, "tls")
	if c.Status != doctorFail || !strings.Contains(c.Detail, "the certificate is for keyorix.lab.example; you connected to 127.0.0.1") {
		t.Fatalf("tls: %+v", c)
	}
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	if !strings.Contains(c.NextStep, "https://keyorix.lab.example:"+port) || !strings.Contains(c.NextStep, "server.certificates.names") {
		t.Fatalf("next step: %s", c.NextStep)
	}
}

func assertNoAcceptWording(t *testing.T, msg string) {
	t.Helper()
	low := strings.ToLower(msg)
	for _, bad := range []string{"[y/n]", "(yes/no)", "accept", "trust it anyway", "continue anyway"} {
		if strings.Contains(low, bad) {
			t.Errorf("offers to accept the certificate (%q): %s", bad, msg)
		}
	}
}

// A pinned login, then the server chains to another CA whose leaf names someone else: that is
// a CA change, and doctor must not repeat the unverified name as a URL to use.
func TestDoctor_TLS_PinnedCAChangedWithWrongName(t *testing.T) {
	isolatePinCLI(t)
	p := testpki.New(t, "kx", "127.0.0.1")
	attacker := testpki.New(t, "evil", "evil.example")
	srv, _ := privateCAServer(t, p)
	if _, err := runLoginCLI(t, "login", "--server", srv.URL, "--ca-fingerprint", testpki.Fingerprint(p.Root.Raw), "--username", "admin"); err != nil {
		t.Fatal(err)
	}
	srv.Use(attacker)
	srv.CloseClientConnections()

	c := runDoctorReport(t).check(t, "tls")
	if c.Status != doctorFail || !strings.Contains(c.Detail, "CA changed") {
		t.Fatalf("tls: %+v", c)
	}
	if strings.Contains(c.Detail+" "+c.NextStep, "evil.example") {
		t.Errorf("doctor repeats a name from an untrusted certificate: %+v", c)
	}
}
