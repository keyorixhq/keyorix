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
