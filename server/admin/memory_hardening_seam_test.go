package admin

import (
	"bytes"
	"errors"
	"log"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/hardening"
)

// TestAdminExecute_HardeningSeamIsTheServerHelper: outside tests the seam is the
// server's own helper (the one server/main.go calls), not a local copy.
func TestAdminExecute_HardeningSeamIsTheServerHelper(t *testing.T) {
	require.Equal(t, reflect.ValueOf(hardening.ApplyMemoryHardening).Pointer(), reflect.ValueOf(applyMemoryHardening).Pointer())
}

// TestAdminExecute_HardeningStatusLineNotInCommandOutput: the real helper logs a
// timestamped status line; it must not reach an admin command's stderr, which
// callers merge with stdout (verify-audit --json) or compare byte for byte.
func TestAdminExecute_HardeningStatusLineNotInCommandOutput(t *testing.T) {
	old := applyMemoryHardening
	t.Cleanup(func() { applyMemoryHardening = old })
	applyMemoryHardening = func() error {
		log.Printf("hardening: core dumps disabled (planted status line)")
		return nil
	}
	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	stderr := captureStderr(t, func() {
		_, _ = captureStdout(t, func() error {
			Execute([]string{"diagnose", "--config", "does-not-exist.yaml"})
			return nil
		})
	})
	require.NotContains(t, stderr, "hardening:")
	require.NotContains(t, logged.String(), "hardening:", "the status line is dropped, not redirected")
	log.Printf("after")
	require.Contains(t, logged.String(), "after", "the logger output is restored after the call")
}

// TestAdminExecute_AppliesMemoryHardeningBeforeTheCommand: Execute calls the
// server's helper before cobra runs any subcommand, and a failure stops the
// command with exit status 1.
func TestAdminExecute_AppliesMemoryHardeningBeforeTheCommand(t *testing.T) {
	old := applyMemoryHardening
	t.Cleanup(func() { applyMemoryHardening = old })

	calls := 0
	applyMemoryHardening = func() error { calls++; return errors.New("planted setrlimit failure") }
	var code int
	stderr := captureStderr(t, func() {
		_, _ = captureStdout(t, func() error {
			code = Execute([]string{"diagnose", "--config", "does-not-exist.yaml"})
			return nil
		})
	})
	require.Equal(t, 1, calls, "Execute must apply the memory hardening")
	require.Equal(t, 1, code, "a hardening failure is fatal, as in the server")
	require.Contains(t, stderr, "memory hardening: planted setrlimit failure")
	require.NotContains(t, stderr, "does-not-exist.yaml",
		"the subcommand must not run when the hardening failed")
}
