package auditanchor

import (
	"context"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// SetReadAnchorDirForTest replaces the directory read CheckAtStart and
// ReadAuditAnchors use until the test ends.
func SetReadAnchorDirForTest(t interface{ Cleanup(func()) }, fn func(ctx context.Context, dir string, progress func()) error) {
	prev := readAnchorDir
	readAnchorDir = func(ctx context.Context, dir string, progress func()) (*auditverify.AnchorDir, error) {
		if err := fn(ctx, dir, progress); err != nil {
			return nil, err
		}
		return prev(ctx, dir, progress)
	}
	t.Cleanup(func() { readAnchorDir = prev })
}

// SetMountinfoForTest replaces the /proc/self/mountinfo CheckAtStart reads
// until the test ends.
func SetMountinfoForTest(t interface{ Cleanup(func()) }, read func() ([]byte, error)) {
	prev := readMountinfo
	readMountinfo = read
	t.Cleanup(func() { readMountinfo = prev })
}

// SetEvalSymlinksForTest replaces the symlink resolution of the mount check
// until the test ends.
func SetEvalSymlinksForTest(t interface{ Cleanup(func()) }, fn func(string) (string, error)) {
	prev := evalSymlinks
	evalSymlinks = fn
	t.Cleanup(func() { evalSymlinks = prev })
}
