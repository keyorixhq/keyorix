package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// TestProjectEnvironmentSeedFailed_HasCuratedWebLabel: the audit event
// CreateProject writes when a project came out short of an environment
// (EventProjectEnvironmentSeedFailed) has a curated entry in the web label table,
// so the Audit page reads "Project created, environments could not be created"
// instead of the humanized fallback. It checks that one event's entry in
// web/src/utils/eventLabels.ts; the emitted-vs-labelled sweep over every event is
// the web test eventLabelsParity.
func TestProjectEnvironmentSeedFailed_HasCuratedWebLabel(t *testing.T) {
	require.Equal(t, "project.environment_seed_failed", EventProjectEnvironmentSeedFailed, "the event name is not renamed")
	src, err := os.ReadFile(filepath.Join(srcpath.RepoRoot(), "web", "src", "utils", "eventLabels.ts"))
	require.NoError(t, err)
	require.Contains(t, string(src),
		"'"+EventProjectEnvironmentSeedFailed+"': 'Project created, environments could not be created'")

	unlabelled, err := os.ReadFile(filepath.Join(srcpath.RepoRoot(), "web", "scripts", "audit-intentionally-unlabelled.mjs"))
	require.NoError(t, err)
	require.NotContains(t, string(unlabelled), "'"+EventProjectEnvironmentSeedFailed+"'",
		"a labelled event must not also be listed as intentionally unlabelled")
}
