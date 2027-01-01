package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"testing"
)

// The stand-in server is this test binary run again (SDKDIFF_FAKE_SERVER=1): it
// reads server.http.port from ./keyorix.yaml, binds it like the real server and
// answers /health, or says "address already in use" when the port is taken.
const fakeServerEnv = "SDKDIFF_FAKE_SERVER"

var fakePortRe = regexp.MustCompile(`port: "(\d+)"`)

func init() {
	if os.Getenv(fakeServerEnv) == "" {
		return
	}
	os.Exit(runFakeServer(os.Getenv(fakeServerEnv)))
}

func runFakeServer(mode string) int {
	if mode == "refuse" {
		fmt.Fprintln(os.Stderr, "invalid configuration: refused")
		return 2
	}
	raw, err := os.ReadFile("keyorix.yaml")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	m := fakePortRe.FindSubmatch(raw)
	if m == nil {
		fmt.Fprintln(os.Stderr, "no port in keyorix.yaml")
		return 3
	}
	l, err := net.Listen("tcp4", "127.0.0.1:"+string(m[1]))
	if err != nil {
		fmt.Fprintf(os.Stderr, "HTTP server failed: %v\n", err)
		return 1
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	go func() { _ = http.Serve(l, mux) }() // #nosec G114 -- loopback stand-in for the test
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	<-sig
	return 0
}

// portRaceFixture writes a config holding the port line startServer rewrites and
// makes startServer pick the given ports first (then real free ones); calls counts the picks.
func portRaceFixture(t *testing.T, mode string, picks []string) (bin, dir string, calls *int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// startServer gives the child a minimal environment, so the mode travels in a
	// wrapper script rather than in the test's own environment.
	bin = filepath.Join(t.TempDir(), "fake-server.sh")
	script := fmt.Sprintf("#!/bin/sh\n%s=%s exec %q\n", fakeServerEnv, mode, exe)
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- executable test stand-in in a private temp dir
		t.Fatal(err)
	}
	dir = t.TempDir()
	cfg := "server:\n  http:\n    port: \"1\"\n"
	if err := os.WriteFile(filepath.Join(dir, "keyorix.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	n := 0
	old := pickPort
	t.Cleanup(func() { pickPort = old })
	pickPort = func() (string, error) {
		i := n
		n++
		if i < len(picks) {
			return picks[i], nil
		}
		return freePort()
	}
	return bin, dir, &n
}

// occupied returns a port held open for the whole test: a child asked to bind it
// fails with "address already in use", as after a lost pick-then-bind race.
func occupied(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

// The picked port is taken between pick and bind: the first boot must be retried
// on a new port instead of failing the leg.
func TestStartServerRetriesWhenThePickedPortIsTakenBeforeTheChildBinds(t *testing.T) {
	bin, dir, calls := portRaceFixture(t, "serve", []string{occupied(t)})
	in, err := startServer(bin, dir, false)
	if err != nil {
		t.Fatalf("startServer: %v", err)
	}
	defer in.Stop()
	if *calls != 2 {
		t.Errorf("port picks = %d, want 2 (one lost race, one retry)", *calls)
	}
}

// A port that stays taken does not loop: exactly maxBootAttempts boots, then the
// error names the race.
func TestStartServerGivesUpAfterBoundedAttempts(t *testing.T) {
	busy := occupied(t)
	bin, dir, calls := portRaceFixture(t, "serve", []string{busy, busy, busy, busy, busy})
	in, err := startServer(bin, dir, false)
	if err == nil {
		in.Stop()
		t.Fatal("startServer succeeded on a taken port")
	}
	if !errors.Is(err, errAddrInUse) {
		t.Errorf("error = %v, want it to wrap errAddrInUse", err)
	}
	if *calls != maxBootAttempts {
		t.Errorf("port picks = %d, want %d", *calls, maxBootAttempts)
	}
}

// Only "address already in use" is retried: a refusal fails on the first boot with
// the child's exit, never a blind retry.
func TestStartServerDoesNotRetryOtherFailures(t *testing.T) {
	bin, dir, calls := portRaceFixture(t, "refuse", nil)
	in, err := startServer(bin, dir, false)
	if err == nil {
		in.Stop()
		t.Fatal("startServer succeeded for a refusing server")
	}
	if errors.Is(err, errAddrInUse) {
		t.Errorf("a refusal was reported as a port race: %v", err)
	}
	if *calls != 1 {
		t.Errorf("port picks = %d, want 1 (no retry)", *calls)
	}
}

func TestLogShowsBindRace(t *testing.T) {
	for log, want := range map[string]bool{
		"listen tcp 127.0.0.1:41234: bind: address already in use\n":  true,
		"Only one usage of each socket address is normally permitted": true,
		"invalid configuration: refused":                              false,
		"":                                                            false,
	} {
		if got := logShowsBindRace([]byte(log)); got != want {
			t.Errorf("logShowsBindRace(%q) = %v, want %v", log, got, want)
		}
	}
}
