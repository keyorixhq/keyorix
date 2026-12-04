package cmd

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/pflag"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient/testpki"
	"github.com/keyorixhq/keyorix/cli/internal/credstore"
)

// ADR-126 2.4 (PR-9): the CLI trusts a server's CA on first login only through an
// out-of-band fingerprint (`keyorix login --ca-fingerprint`, KEYORIX_CA_FINGERPRINT) or a
// CA file. There is no trust-on-first-use prompt, on a terminal or off it. A pinned CA that
// the server no longer chains to is a hard error. Every case below runs the real command
// tree against a real TLS server presenting a private-ca chain (leaf, issuer, root).

// privateCAServer serves the routes login and status use and counts sign-in attempts, so a
// test can prove that no credential reached the server.
func privateCAServer(t *testing.T, p *testpki.PKI) (*testpki.Server, *atomic.Int32) {
	t.Helper()
	var logins atomic.Int32
	srv := testpki.NewServer(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/health":
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		case "/auth/login":
			logins.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"token": "tok-pin"}})
		case "/api/v1/auth/profile":
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":1,"username":"admin"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, &logins
}

// isolatePinCLI is isolateCLI plus the fingerprint sources and the login flags, which
// cobra does not reset between Execute calls.
func isolatePinCLI(t *testing.T) *credstore.FileStore {
	t.Helper()
	store := isolateCLI(t)
	t.Setenv(caFingerprintEnv, "")
	t.Setenv("KEYORIX_PASSWORD", "pw") // the password source logins use here; never --password
	t.Setenv("KEYORIX_PASSWORD_FILE", "")
	reset := func() {
		loginCAFingerprint, loginUsername, loginPassword, loginServerURL = "", "", "", ""
		// cobra keeps a flag's Changed bit across Execute calls; an earlier test's
		// --password would otherwise be refused here as if passed again.
		loginCmd.Flags().VisitAll(func(f *pflag.Flag) { f.Changed = false })
	}
	reset()
	t.Cleanup(reset)
	return store
}

func runLoginCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	out, err := runCLI(t, args...)
	loginCAFingerprint, loginUsername, loginPassword, loginServerURL = "", "", "", ""
	return out, err
}

func TestLogin_CAFingerprintPinsTheRoot(t *testing.T) {
	store := isolatePinCLI(t)
	p := testpki.New(t, "kx", "127.0.0.1")
	srv, logins := privateCAServer(t, p)
	fp := testpki.Fingerprint(p.Root.Raw)

	out, err := runLoginCLI(t, "login", "--server", srv.URL, "--ca-fingerprint", fp, "--username", "admin")
	if err != nil {
		t.Fatalf("login --ca-fingerprint: %v", err)
	}
	if logins.Load() != 1 || !strings.Contains(out, fp) {
		t.Fatalf("logins=%d out=%q; want one sign-in and the pinned fingerprint named", logins.Load(), out)
	}
	creds, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if creds.CAFingerprint != fp || creds.Token != "tok-pin" {
		t.Fatalf("stored = %+v, want the pin and the token", creds)
	}
	// The pin is the root alone, 0600, in the CLI's config directory (ADR-126 2.4).
	if filepath.Dir(creds.CAFile) != filepath.Dir(store.Path()) {
		t.Fatalf("pin file %s is not in the CLI config dir %s", creds.CAFile, filepath.Dir(store.Path()))
	}
	info, err := os.Stat(creds.CAFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("pin file mode: %v %v", info, err)
	}
	data, _ := os.ReadFile(creds.CAFile)
	if string(data) != string(p.RootPEM()) {
		t.Fatalf("pin file holds %q, want the root PEM only", data)
	}

	// Every later command verifies against the pin with no flag.
	if out, err := runCLI(t, "status"); err != nil || !strings.Contains(out, "Health: healthy") {
		t.Fatalf("status after pinning = %q, %v", out, err)
	}
}

func TestLogin_CAFingerprintFromEnv(t *testing.T) {
	store := isolatePinCLI(t)
	p := testpki.New(t, "kx", "127.0.0.1")
	srv, _ := privateCAServer(t, p)
	// The short form the banner's CLI line uses: no colons, lower case.
	short := "sha256:" + strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(testpki.Fingerprint(p.Root.Raw), "SHA256:"), ":", ""))
	t.Setenv(caFingerprintEnv, short)

	if _, err := runLoginCLI(t, "login", "--server", srv.URL, "--username", "admin"); err != nil {
		t.Fatalf("login with %s: %v", caFingerprintEnv, err)
	}
	if creds, _ := store.Load(); creds.CAFingerprint != testpki.Fingerprint(p.Root.Raw) {
		t.Fatalf("stored pin %q, want the canonical form", creds.CAFingerprint)
	}
}

// No TOFU (ADR-126 decision 3): with neither a fingerprint nor a CA file, an untrusted CA
// is refused before any prompt, even on a terminal with "yes" typed on stdin. Nothing is
// sent to the server and nothing is stored.
func TestLogin_UntrustedCARefusedBeforeAnyPrompt(t *testing.T) {
	store := isolatePinCLI(t)
	p := testpki.New(t, "kx", "127.0.0.1")
	srv, logins := privateCAServer(t, p)

	pipeStdin(t, "yes\nyes\nadmin\n")
	hidden := fakeTerminal(t, "yes")

	var runErr error
	_, stderr := captureStdoutAndStderr(t, func() {
		_, runErr = runLoginCLI(t, "login", "--server", srv.URL)
	})
	if runErr == nil {
		t.Fatal("login trusted a CA nobody vouched for")
	}
	if strings.Contains(stderr, "Username") || strings.Contains(stderr, "Password") || *hidden != 0 {
		t.Fatalf("login prompted before trust was settled (hidden reads %d), stderr:\n%s", *hidden, stderr)
	}
	if logins.Load() != 0 {
		t.Fatalf("a sign-in reached the server %d time(s) before trust was settled", logins.Load())
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("a refused login stored credentials")
	}
	msg := describeForUser(runErr)
	for _, want := range []string{testpki.Fingerprint(p.Root.Raw), "keyorix login --ca-fingerprint <", "--ca-file"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal lacks %q:\n%s", want, msg)
		}
	}
	if code, _ := classifyError(runErr, true); code != exitUnreach {
		t.Errorf("exit code %d, want %d (TLS certificate refused)", code, exitUnreach)
	}
}

// Every way of naming the wrong trust is refused before a credential is sent.
func TestLogin_WrongTrustRefused(t *testing.T) {
	p := testpki.New(t, "kx", "127.0.0.1")
	other := testpki.New(t, "other", "127.0.0.1")
	otherCA := filepath.Join(t.TempDir(), "other.pem")
	if err := os.WriteFile(otherCA, other.RootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	ownCA := filepath.Join(t.TempDir(), "own.pem")
	if err := os.WriteFile(ownCA, p.RootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"wrong fingerprint", []string{"--ca-fingerprint", testpki.Fingerprint(other.Root.Raw)}, "does not match"},
		{"leaf fingerprint", []string{"--ca-fingerprint", testpki.Fingerprint(p.Leaf.Raw)}, "not a CA"},
		{"malformed fingerprint", []string{"--ca-fingerprint", "SHA256:12:34"}, "64 hex digits"},
		{"CA file of another CA", []string{"--ca-file", otherCA}, "not trusted"},
		{"fingerprint and CA file together", []string{"--ca-fingerprint", testpki.Fingerprint(p.Root.Raw), "--ca-file", ownCA}, "not both"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := isolatePinCLI(t)
			srv, logins := privateCAServer(t, p)
			args := append([]string{"login", "--server", srv.URL, "--username", "admin"}, tc.args...)
			_, err := runLoginCLI(t, args...)
			if err == nil {
				t.Fatal("login succeeded")
			}
			if msg := describeForUser(err); !strings.Contains(msg, tc.want) {
				t.Fatalf("error lacks %q:\n%s", tc.want, msg)
			}
			if logins.Load() != 0 {
				t.Fatal("a credential reached the server")
			}
			if _, err := store.Load(); err == nil {
				t.Fatal("a refused login stored credentials")
			}
		})
	}
}

// ADR-126 2.4: a pinned server whose chain no longer verifies is a hard error, and the pin
// is not touched. Re-pinning takes a new out-of-band fingerprint.
func TestPinnedCA_ChangedIsHardErrorThenRepin(t *testing.T) {
	store := isolatePinCLI(t)
	p := testpki.New(t, "kx", "127.0.0.1")
	rotated := testpki.New(t, "kx-r2", "127.0.0.1")
	srv, _ := privateCAServer(t, p)
	if _, err := runLoginCLI(t, "login", "--server", srv.URL, "--ca-fingerprint", testpki.Fingerprint(p.Root.Raw), "--username", "admin"); err != nil {
		t.Fatal(err)
	}
	before, _ := store.Load()

	srv.Use(rotated)
	srv.CloseClientConnections()
	_, err := runCLI(t, "status")
	if err == nil {
		t.Fatal("status trusted a server whose CA changed")
	}
	msg := describeForUser(err)
	for _, want := range []string{"CA changed", "rotation or an attack", testpki.Fingerprint(p.Root.Raw), testpki.Fingerprint(rotated.Root.Raw)} {
		if !strings.Contains(msg, want) {
			t.Errorf("changed-CA error lacks %q:\n%s", want, msg)
		}
	}
	// A plain re-login without a new fingerprint is refused the same way.
	if _, err := runLoginCLI(t, "login", "--username", "admin"); err == nil ||
		!strings.Contains(describeForUser(err), "CA changed") {
		t.Fatalf("re-login without a fingerprint = %v, want the changed-CA error", err)
	}
	if after, _ := store.Load(); after != before {
		t.Fatalf("a refused command changed the stored pin: %+v -> %+v", before, after)
	}

	if _, err := runLoginCLI(t, "login", "--ca-fingerprint", testpki.Fingerprint(rotated.Root.Raw), "--username", "admin"); err != nil {
		t.Fatalf("re-pin with the new fingerprint: %v", err)
	}
	if creds, _ := store.Load(); creds.CAFingerprint != testpki.Fingerprint(rotated.Root.Raw) {
		t.Fatalf("pin after re-login = %s", creds.CAFingerprint)
	}
	if _, err := runCLI(t, "status"); err != nil {
		t.Fatalf("status after re-pin: %v", err)
	}
}

// config set ca_file replaces a pin with an operator-named file; unset removes both.
func TestPinnedCA_ConfigSetAndUnsetDropThePin(t *testing.T) {
	store := isolatePinCLI(t)
	p := testpki.New(t, "kx", "127.0.0.1")
	srv, _ := privateCAServer(t, p)
	if _, err := runLoginCLI(t, "login", "--server", srv.URL, "--ca-fingerprint", testpki.Fingerprint(p.Root.Raw), "--username", "admin"); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, "config", "get", "ca_file")
	if err != nil || !strings.Contains(out, testpki.Fingerprint(p.Root.Raw)) {
		t.Fatalf("config get ca_file = %q, %v; want the pin named", out, err)
	}
	own := filepath.Join(t.TempDir(), "org-ca.pem")
	if err := os.WriteFile(own, p.RootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "config", "set", "ca_file", own); err != nil {
		t.Fatal(err)
	}
	if creds, _ := store.Load(); creds.CAFile != own || creds.CAFingerprint != "" {
		t.Fatalf("after config set: %+v, want the named file and no pin", creds)
	}
	if _, err := runLoginCLI(t, "login", "--ca-fingerprint", testpki.Fingerprint(p.Root.Raw), "--username", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "config", "unset", "ca_file"); err != nil {
		t.Fatal(err)
	}
	if creds, _ := store.Load(); creds.CAFile != "" || creds.CAFingerprint != "" {
		t.Fatalf("after config unset: %+v", creds)
	}
}

// The pin file is checked against the stored fingerprint on every command: a file swapped
// on disk is refused, not trusted.
func TestPinnedCA_SwappedPinFileRefused(t *testing.T) {
	store := isolatePinCLI(t)
	p := testpki.New(t, "kx", "127.0.0.1")
	evil := testpki.New(t, "evil", "127.0.0.1")
	srv, _ := privateCAServer(t, p)
	if _, err := runLoginCLI(t, "login", "--server", srv.URL, "--ca-fingerprint", testpki.Fingerprint(p.Root.Raw), "--username", "admin"); err != nil {
		t.Fatal(err)
	}
	creds, _ := store.Load()
	if err := os.WriteFile(creds.CAFile, evil.RootPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.Use(evil)
	srv.CloseClientConnections()
	if _, err := runCLI(t, "status"); err == nil || !strings.Contains(err.Error(), "no longer holds") {
		t.Fatalf("status with a swapped pin file = %v", err)
	}
}

// describeForUser is the message Run prints for err.
func describeForUser(err error) string {
	_, msg := classifyError(err, true)
	return msg
}
