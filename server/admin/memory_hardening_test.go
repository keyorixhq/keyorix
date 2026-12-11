package admin

// memory_hardening_test.go: every admin command runs with core dumps disabled,
// as the server does (F3 of the keys audit). main.go dispatches `admin` before
// its own hardening.ApplyMemoryHardening call, so before Execute called it a
// rotate, rotate-kek, migrate-provider, backup or restore holding the
// passphrase, the KEK and the DEK could crash into a core file.

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAdminExecute_DisablesCoreDumps: the real helper, through Execute, leaves
// RLIMIT_CORE at 0 for the process.
func TestAdminExecute_DisablesCoreDumps(t *testing.T) {
	var before syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_CORE, &before))
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_CORE, &before) })
	// Raise the soft limit so the assertion cannot pass on the environment's default.
	// A hard limit of 0 cannot be raised again: then an earlier test of this
	// process already ran Execute (it lowers both limits) or the environment set it,
	// and the premise cannot be built here. The seam tests cover the call then.
	if before.Max == 0 {
		t.Skip("RLIMIT_CORE hard limit is already 0 in this process (an earlier Execute, or the environment); " +
			"TestAdminExecute_AppliesMemoryHardeningBeforeTheCommand and TestAdminExecute_HardeningSeamIsTheServerHelper cover the call")
	}
	raised := syscall.Rlimit{Cur: before.Max, Max: before.Max}
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_CORE, &raised))

	_ = captureStderr(t, func() {
		_, _ = captureStdout(t, func() error {
			_ = Execute([]string{"diagnose", "--config", "does-not-exist.yaml"})
			return nil
		})
	})
	var after syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_CORE, &after))
	require.Zero(t, after.Cur, "admin commands must run with core dumps disabled (RLIMIT_CORE soft limit 0)")
}
