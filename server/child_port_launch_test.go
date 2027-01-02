package main

// child_port_launch_test.go: the launch path the process tests share, against
// the gap child_port_gap_test.go reproduces. It uses only symbols that exist
// without the retry (swStartServer keeps its signature), so it compiles on the
// tree before the fix and fails there: the server launched on a port another
// listener took never binds, and the launch reports nothing.

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestChildLaunch_SurvivesThePickedPortBeingTakenFirst(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()
	env := append(baseEnv(dir), "KEYORIX_MASTER_PASSWORD=test-passphrase-sw")
	initToMigrated(t, bin, dir, env, "--dev")

	port := freeTCPPort(t)
	thief, err := net.Listen("tcp", "127.0.0.1:"+port) // the other process that wins the gap
	if err != nil {
		t.Fatalf("the test's stand-in for another process could not take port %s: %v", port, err)
	}
	defer func() { _ = thief.Close() }()
	setConfigPort(t, filepath.Join(dir, "keyorix.yaml"), port)

	srv := swStartServer(t, bin, dir)
	srv.waitLog(t, "HTTP server listening on", 30*time.Second)
}
