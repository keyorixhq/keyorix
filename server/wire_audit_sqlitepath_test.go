package main

import (
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/stretchr/testify/require"
)

// TestAuditHighWaterWitnessPathFor_FollowsTheFileTheServerOpens: the witness
// sits beside the real database under every spelling of storage.database.path;
// a "file:" URI used to put it in a directory called "file:<dir>" relative to
// the working directory, where verify-audit and accept-loss never looked.
func TestAuditHighWaterWitnessPathFor_FollowsTheFileTheServerOpens(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "k.db")
	want := auditverify.WitnessPath(abs)
	for _, spelling := range []string{
		abs,
		"file:" + abs,
		"file://" + abs,
		"file:" + abs + "?_pragma=busy_timeout(5000)",
		abs + "?_pragma=busy_timeout(5000)",
	} {
		require.Equal(t, want, auditHighWaterWitnessPathFor(spelling), spelling)
	}
	require.Equal(t, auditverify.WitnessPath("./secrets.db"), auditHighWaterWitnessPathFor(""))
}
