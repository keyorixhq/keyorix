package handlers

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// TestSafeSSOErrors_AreWholeCoreMessages: every safeSSOErrors entry is a whole error
// text internal/core/sso.go returns (an errors.New / fmt.Errorf literal or an SSOMsg*
// constant), so the exact match cannot silently stop matching a refusal core still
// produces, and no entry is a fragment that only a substring match would hit.
func TestSafeSSOErrors_AreWholeCoreMessages(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(srcpath.RepoRoot(), "internal", "core", "sso.go")) // #nosec G304 -- fixed repo path
	require.NoError(t, err)
	literals := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:errors\.New|fmt\.Errorf)\("((?:[^"\\]|\\.)*)"\)`).FindAllSubmatch(src, -1) {
		literals[string(m[1])] = true
	}
	refusals := map[string]bool{
		core.SSOMsgGroupReconcileRefused: true, core.SSOMsgRoleReconcileRefused: true, core.SSOMsgLastAdminRemovalRefused: true,
		core.SSOMsgNoAccountMatches: true,
	}
	for msg := range safeSSOErrors {
		if refusals[msg] {
			continue
		}
		assert.True(t, literals[msg], "safeSSOErrors entry %q is not a whole error literal in internal/core/sso.go", msg)
	}
}
