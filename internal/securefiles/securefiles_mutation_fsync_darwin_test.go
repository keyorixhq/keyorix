//go:build darwin

package securefiles

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// securefiles.go SyncDir `serr != nil` (RELEASE-MUTATION-CHECKS-DEC-1): a failed
// directory fsync is returned, not swallowed behind a successful Close. On
// darwin fsync(2) on a character device returns ENOTSUP ("operation not
// supported by device"), which reaches the branch without needing a failing disk.
func TestSyncDir_FsyncError_IsReturned(t *testing.T) {
	err := SyncDir("/dev/null")
	require.Error(t, err, "SyncDir must report the fsync failure")
}
