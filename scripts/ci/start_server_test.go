package ci_test

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestStartServerScript runs the REAL scripts/start-server.sh against a fake server binary
// (testdata/start-server/fakeserver) that records its calls and listens where the generated
// config says. It pins: the script drives admin init --dev / encryption init / migrate in a
// temp dir with the current server's flags and config path, binds loopback on the chosen
// port, prints how to stop the server, and refuses (without creating anything) when the
// binary is missing or the port is taken. It does not start the real server; the real-binary
// run is recorded in the PR body.
func TestStartServerScript(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "start-server.sh"))
	if err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(t.TempDir(), "keyorix-server")
	build := exec.Command("go", "build", "-o", fake, filepath.Join("testdata", "start-server", "fakeserver", "main.go")) //nolint:gosec // fixed test fixture
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake server: %v\n%s", err, out)
	}

	freePort := func(t *testing.T) string {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	}

	type result struct {
		stdout, stderr string
		code           int
		work, calls    string
	}
	run := func(t *testing.T, bin string, extraEnv []string, args ...string) result {
		t.Helper()
		tmp := t.TempDir()
		work := filepath.Join(tmp, "work")
		calls := filepath.Join(tmp, "calls.log")
		cmd := exec.Command("bash", append([]string{script}, args...)...) //nolint:gosec // this repo's own script
		env := []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "TMPDIR=" + tmp,
			"KEYORIX_SERVER_BIN=" + bin, "FAKE_SERVER_LOG=" + calls, "KEYORIX_START_HEALTH_WAIT=10",
			"FAKE_SERVER_TTL=8",
		}
		if !hasArg(args, "--dir") {
			env = append(env, "KEYORIX_START_DIR="+work)
		}
		cmd.Env = append(env, extraEnv...)
		var so, se bytes.Buffer
		cmd.Stdout, cmd.Stderr = &so, &se
		err := cmd.Run()
		res := result{stdout: so.String(), stderr: se.String(), work: work, calls: calls}
		if ee, ok := err.(*exec.ExitError); ok {
			res.code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("run script: %v", err)
		}
		t.Cleanup(func() { // the fake also exits by itself after its TTL
			if b, err := os.ReadFile(filepath.Join(work, "server.pid")); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
					_ = syscall.Kill(pid, syscall.SIGTERM)
				}
			}
		})
		return res
	}
	readCalls := func(t *testing.T, p string) string {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(b)
	}

	// runOnFreePort runs the script on a port freePort picked. freePort closes its
	// listener before the script looks at the port, so another process can take it
	// in between (the gap of server/child_port_retry_test.go): a refusal saying the
	// port is "already in use" is retried on a fresh port, at most 3 runs in all.
	runOnFreePort := func(t *testing.T, bin string, extraEnv []string) (result, string) {
		t.Helper()
		for attempt := 1; ; attempt++ {
			port := freePort(t)
			r := run(t, bin, extraEnv, "--port", port)
			if r.code == 0 || attempt == 3 || !strings.Contains(r.stderr, "already in use") {
				return r, port
			}
			t.Logf("attempt %d: port %s was taken before the script looked at it; retrying on a fresh one", attempt, port)
		}
	}

	t.Run("starts_with_current_flags_on_loopback", func(t *testing.T) {
		r, port := runOnFreePort(t, fake, nil)
		if r.code != 0 {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
		}
		calls := readCalls(t, r.calls)
		for _, want := range []string{
			"admin\tcwd=" + realPath(t, r.work) + "\targs=admin init --dev --config keyorix.yaml",
			"args=admin encryption init --config keyorix.yaml",
			"args=admin migrate --config keyorix.yaml",
			"serve\tcwd=" + realPath(t, r.work) + "\targs=\tconfig_env=keyorix.yaml\tpassphrase_set=true",
			"listen 127.0.0.1:" + port, // the config the script edited is the one the server read
		} {
			if !strings.Contains(calls, want) {
				t.Errorf("calls log lacks %q:\n%s", want, calls)
			}
		}
		cfg, err := os.ReadFile(filepath.Join(r.work, "keyorix.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(cfg), "\n    host: \"127.0.0.1\"\n") || !strings.Contains(string(cfg), "\n    port: \""+port+"\"\n") {
			t.Errorf("config not pinned to loopback:%s\n%s", port, cfg)
		}
		if !strings.Contains(string(cfg), "port: \"9090\"") {
			t.Errorf("the gRPC port line must stay untouched:\n%s", cfg)
		}
		pid, err := os.ReadFile(filepath.Join(r.work, "server.pid"))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"http://127.0.0.1:" + port, "stop it:        kill " + strings.TrimSpace(string(pid)), "remove it all:"} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
			}
		}
		for _, f := range []string{"master-passphrase", "keyorix.yaml"} {
			fi, err := os.Stat(filepath.Join(r.work, f))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v, want 0600", f, fi.Mode().Perm())
			}
		}
	})

	t.Run("refuses_when_binary_missing", func(t *testing.T) {
		r, _ := runOnFreePort(t, filepath.Join(t.TempDir(), "no-such-keyorix-server"), nil)
		if r.code == 0 {
			t.Fatalf("expected a refusal, got exit 0\n%s", r.stdout)
		}
		for _, want := range []string{"server binary not found", "make build-server", "Nothing was started"} {
			if !strings.Contains(r.stderr, want) {
				t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
			}
		}
		if _, err := os.Stat(r.work); !os.IsNotExist(err) {
			t.Errorf("a refused run must not create the work dir (stat err: %v)", err)
		}
		if c := readCalls(t, r.calls); c != "" {
			t.Errorf("nothing may be executed, got:\n%s", c)
		}
	})

	t.Run("refuses_when_port_taken", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
		r := run(t, fake, nil, "--port", port)
		if r.code == 0 || !strings.Contains(r.stderr, "already in use") {
			t.Fatalf("expected an 'already in use' refusal, exit %d\n%s", r.code, r.stderr)
		}
		if c := readCalls(t, r.calls); c != "" {
			t.Errorf("nothing may be executed, got:\n%s", c)
		}
	})

	t.Run("rejects_bad_port", func(t *testing.T) {
		for _, p := range []string{"abc", "0", "70000"} {
			r := run(t, fake, nil, "--port", p)
			if r.code == 0 || !strings.Contains(r.stderr, "port") {
				t.Errorf("--port %s: exit %d, stderr %q", p, r.code, r.stderr)
			}
		}
	})

	t.Run("reports_server_that_exits_early", func(t *testing.T) {
		r, _ := runOnFreePort(t, fake, []string{"FAKE_EXIT_ON_START=1"})
		if r.code == 0 || !strings.Contains(r.stderr, "exited before it became healthy") {
			t.Fatalf("exit %d, stderr:\n%s", r.code, r.stderr)
		}
	})

	t.Run("reports_failed_init_step", func(t *testing.T) {
		r, _ := runOnFreePort(t, fake, []string{"FAKE_FAIL_STEP=migrate"})
		if r.code == 0 || !strings.Contains(r.stderr, "admin migrate") || !strings.Contains(r.stderr, "forced failure") {
			t.Fatalf("exit %d, stderr:\n%s", r.code, r.stderr)
		}
		if strings.Contains(readCalls(t, r.calls), "serve") {
			t.Error("the server must not start after a failed init step")
		}
	})

	t.Run("keeps_existing_config", func(t *testing.T) {
		var (
			port, dir, seed string
			r               result
		)
		for attempt := 1; ; attempt++ { // the retry of runOnFreePort, with the seeded config to rewrite
			port = freePort(t)
			dir = t.TempDir()
			seed = "server:\n  http:\n    host: \"127.0.0.1\"\n    port: \"" + port + "\"\n"
			if err := os.WriteFile(filepath.Join(dir, "keyorix.yaml"), []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}
			r = run(t, fake, nil, "--port", port, "--dir", dir)
			if r.code == 0 || attempt == 3 || !strings.Contains(r.stderr, "already in use") {
				break
			}
		}
		r.work = dir
		if r.code != 0 {
			t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
		}
		if c := readCalls(t, r.calls); strings.Contains(c, "admin") || !strings.Contains(c, "serve") {
			t.Errorf("an existing config must skip init and still serve:\n%s", c)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "keyorix.yaml")); string(got) != seed {
			t.Errorf("existing config was modified:\n%s", got)
		}
	})
}

func hasArg(args []string, want string) bool {
	return slices.Contains(args, want)
}

// realPath resolves symlinks (macOS TMPDIR lives under /var -> /private/var) so the path the
// fake reports from os.Getwd matches.
func realPath(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
