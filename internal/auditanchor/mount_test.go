package auditanchor_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
)

const (
	emptyDirRoot = "/var/lib/kubelet/pods/0a1b2c3d/volumes/kubernetes.io~empty-dir/anchors"
	anonRoot     = "/var/lib/docker/volumes/3f1c9a0e5b7d2c4a8e6f1b0d9c3a5e7f2b4d6a8c0e1f3a5b7c9d1e3f5a7b9c1d/_data"
)

func mountinfoFor(root, point string) []byte {
	return []byte("29 1 0:26 / / rw,relatime - overlay overlay rw\n" +
		fmt.Sprintf("3021 29 259:1 %s %s rw,relatime - ext4 /dev/nvme0n1p1 rw\n", root, point))
}

func resolvedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

// ADR-127 A1.3 row 3 (#5423): an emptyDir or an anonymous volume is empty and
// readable, so the start check passed and the anchors went with the pod. The
// start is refused and the message names the mount and the way out.
func TestCheckAtStart_NonPersistentMount_RefusesStart(t *testing.T) {
	for _, tc := range []struct{ name, root, what string }{
		{"kubernetes emptyDir", emptyDirRoot, "a Kubernetes emptyDir volume"},
		{"docker anonymous volume", anonRoot, "an anonymous container volume"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := resolvedTempDir(t)
			auditanchor.SetMountinfoForTest(t, func() ([]byte, error) { return mountinfoFor(tc.root, dir), nil })

			warning, err := auditanchor.CheckAtStart(context.Background(), dir, time.Minute)
			require.Error(t, err)
			require.Empty(t, warning)
			require.Contains(t, err.Error(), "audit.anchor_publication.dir "+dir+" is on the mount "+dir+", "+tc.what)
			require.Contains(t, err.Error(), "persistent volume")
			require.Contains(t, err.Error(), "host bind mount")
			require.NotContains(t, err.Error(), "/var/lib/kubelet", "the node's directory stays out of the message")
		})
	}
}

// The allow side: a PVC, a hostPath and a named volume start.
func TestCheckAtStart_PersistentMount_Starts(t *testing.T) {
	for _, tc := range []struct{ name, root string }{
		{"persistent volume claim", "/"},
		{"hostPath", "/srv/keyorix-anchors"},
		{"docker named volume", "/var/lib/docker/volumes/keyorix-anchors/_data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := resolvedTempDir(t)
			auditanchor.SetMountinfoForTest(t, func() ([]byte, error) { return mountinfoFor(tc.root, dir), nil })

			warning, err := auditanchor.CheckAtStart(context.Background(), dir, time.Minute)
			require.NoError(t, err)
			require.Empty(t, warning)
		})
	}
}

// A symlink to an emptyDir is followed: the directory that holds the anchors
// is the one refused.
func TestCheckAtStart_SymlinkToEmptyDir_RefusesStart(t *testing.T) {
	real := resolvedTempDir(t)
	link := filepath.Join(resolvedTempDir(t), "anchors")
	require.NoError(t, os.Symlink(real, link))
	auditanchor.SetMountinfoForTest(t, func() ([]byte, error) { return mountinfoFor(emptyDirRoot, real), nil })

	_, err := auditanchor.CheckAtStart(context.Background(), link, time.Minute)
	require.Error(t, err)
	require.Contains(t, err.Error(), "is on the mount "+real)
}

// No /proc (not Linux) says nothing; another read error is a warning and the
// start goes on, never silent.
func TestCheckAtStart_MountinfoUnreadable(t *testing.T) {
	dir := resolvedTempDir(t)

	auditanchor.SetMountinfoForTest(t, func() ([]byte, error) { return nil, os.ErrNotExist })
	warning, err := auditanchor.CheckAtStart(context.Background(), dir, time.Minute)
	require.NoError(t, err)
	require.Empty(t, warning)

	auditanchor.SetMountinfoForTest(t, func() ([]byte, error) { return nil, errors.New("permission denied") })
	warning, err = auditanchor.CheckAtStart(context.Background(), dir, time.Minute)
	require.NoError(t, err)
	require.Contains(t, warning, "cannot read /proc/self/mountinfo (permission denied)")
	require.Contains(t, warning, dir)
}

// The mount check resolves the directory's path, which touches the possibly
// hung mount itself: it runs inside the stall bound, so a hang there refuses
// the start instead of hanging it.
func TestCheckAtStart_MountCheckStalls_RefusedWithinBound(t *testing.T) {
	dir := resolvedTempDir(t)
	auditanchor.SetMountinfoForTest(t, func() ([]byte, error) { return mountinfoFor("/", dir), nil })
	release := make(chan struct{})
	auditanchor.SetEvalSymlinksForTest(t, func(string) (string, error) { <-release; return dir, nil })
	t.Cleanup(func() { close(release) })

	done := make(chan error, 1)
	go func() {
		_, err := auditanchor.CheckAtStart(context.Background(), dir, 100*time.Millisecond)
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
		require.Contains(t, err.Error(), "did not answer the start-up check")
	case <-time.After(5 * time.Second):
		t.Fatal("CheckAtStart hung in the mount check instead of refusing the start")
	}
}

// A relative directory is made absolute before the mount lookup: it is
// refused on an emptyDir like the absolute path is.
func TestCheckAtStart_RelativeDirOnEmptyDir_RefusesStart(t *testing.T) {
	base := resolvedTempDir(t)
	t.Chdir(base)
	require.NoError(t, os.Mkdir("anchors", 0o700))
	auditanchor.SetMountinfoForTest(t, func() ([]byte, error) { return mountinfoFor(emptyDirRoot, base), nil })

	_, err := auditanchor.CheckAtStart(context.Background(), "anchors", time.Minute)
	require.Error(t, err)
	require.Contains(t, err.Error(), "audit.anchor_publication.dir anchors is on the mount "+base+", a Kubernetes emptyDir volume")
}
