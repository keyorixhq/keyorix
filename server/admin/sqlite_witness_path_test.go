package admin

import (
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/stretchr/testify/require"
)

// TestWitnessPathForDatabase_FollowsTheFileTheServerOpens: the helper accept-loss,
// repair-row and verify-audit share puts the witness beside the real database.
func TestWitnessPathForDatabase_FollowsTheFileTheServerOpens(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "k.db")
	want := auditverify.WitnessPath(abs)
	for name, spelling := range pathSpellings(abs) {
		require.Equal(t, want, witnessPathForDatabase(spelling), name)
	}
	require.Equal(t, auditverify.WitnessPath("./secrets.db"), witnessPathForDatabase(""))
}
