package main

// child_port_gap_test.go: reproduces, deterministically, the gap freeTCPPort
// leaves between handing out a port and the child server binding it (merge-queue
// run 53060914903, TestSchemaFloorWatch_SQLite_RunningServerStopsWhenFloorRises:
// "HTTP server failed to start: failed to bind"). A second listener takes the
// number the helper returned before the child starts, which is what any other
// test process on the runner does by chance; the child then cannot bind and
// exits. It needs nothing but the helper as it is, so it also runs against the
// tree before the retry was added and shows the failure there.

import (
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// childPortInstall is an admin-init --dev install in a fresh directory, migrated
// and ready to boot; its HTTP port is still the template default.
func childPortInstall(t *testing.T) (bin, dir string, env []string) {
	t.Helper()
	bin = buildServerBinary(t)
	dir = t.TempDir()
	env = append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=child-port-gap-test-passphrase")
	initToMigrated(t, bin, dir, env, "--dev")
	return bin, dir, env
}

func TestChildPortGap_PortFromFreeTCPPortTakenBeforeTheChildBinds(t *testing.T) {
	bin, dir, env := childPortInstall(t)

	port := freeTCPPort(t)
	thief, err := net.Listen("tcp", "127.0.0.1:"+port) // the other process that wins the gap
	if err != nil {
		t.Fatalf("the test's stand-in for another process could not take port %s: %v", port, err)
	}
	defer func() { _ = thief.Close() }()
	setConfigPort(t, filepath.Join(dir, "keyorix.yaml"), port)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin) //nolint:gosec // this suite's own binary
	cmd.Dir, cmd.Env = dir, append(env, "KEYORIX_CONFIG_PATH=./keyorix.yaml")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the child was still running 60s after its port was taken:\n%s", out)
	}
	if err == nil {
		t.Fatalf("the child exited 0 on a port another listener holds:\n%s", out)
	}
	if !strings.Contains(string(out), "failed to bind HTTP listener") {
		t.Fatalf("the child exited, but not on the bind failure this test reproduces:\n%s", out)
	}
}
