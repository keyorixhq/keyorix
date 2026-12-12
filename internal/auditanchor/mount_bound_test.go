package auditanchor_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
)

// Reading the mount table is part of the mount check and runs inside the
// stall bound too: a read that never returns refuses the start.
func TestCheckAtStart_MountinfoReadStalls_RefusedWithinBound(t *testing.T) {
	dir := resolvedTempDir(t)
	release := make(chan struct{})
	auditanchor.SetMountinfoForTest(t, func() ([]byte, error) { <-release; return mountinfoFor("/", dir), nil })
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
