//go:build !windows

package admin

// csrf_rotate_key_registered_test.go: the command exists, takes no arguments
// and its --help tells the operator the one thing the command cannot do for
// them (restart the replicas). Kept apart from csrf_rotate_key_test.go so it
// compiles, and fails, at a base where the command is missing.

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCSRFRotateKey_CommandRegisteredWithHelp(t *testing.T) {
	cmd, rest, err := rootCmd.Find([]string{"rotate-csrf-key"})
	require.NoError(t, err)
	require.NotNil(t, cmd)
	require.Equal(t, "rotate-csrf-key", cmd.Name(), "the command must be registered on the admin root")
	require.Empty(t, rest)
	require.NotEmpty(t, cmd.Short)
	require.Contains(t, cmd.Long, "RUNNING SERVER KEEPS THE RING IT LOADED UNTIL IT RESTARTS")
	require.Contains(t, cmd.Long, "admin.csrf.rotate_key")
	require.Error(t, cmd.Args(cmd, []string{"extra"}), "no positional arguments")
}
