//go:build linux

package sqliteintegrity

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A systemd unit's MemoryMax= sits on the unit's own cgroup, so the limit is
// looked for there and on every ancestor, not only on the cgroup root.
func TestCgroupV2Dirs_OwnCgroupAndAncestors(t *testing.T) {
	self := filepath.Join(t.TempDir(), "cgroup")
	for _, tc := range []struct {
		content string
		want    []string
	}{
		{"0::/system.slice/keyorix.service\n", []string{"/r", "/r/system.slice/keyorix.service", "/r/system.slice"}},
		{"0::/\n", []string{"/r"}},
		{"12:memory:/docker/abc\n", []string{"/r"}}, // cgroup v1 only: root's v1 files are read instead
		{"0::/../../etc\n", []string{"/r", "/r/etc"}},
	} {
		require.NoError(t, os.WriteFile(self, []byte(tc.content), 0o600))
		require.Equal(t, tc.want, cgroupV2Dirs("/r", self), "%q", tc.content)
	}
	require.Equal(t, []string{"/r"}, cgroupV2Dirs("/r", filepath.Join(t.TempDir(), "missing")))
}
