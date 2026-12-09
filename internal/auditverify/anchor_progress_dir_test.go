package auditverify_test

// ANCHOR-TAILS-L6 review (MEDIUM-1): a read of the anchor directory is cut
// off one bound after its last progress report (a hung mount mid-read), and
// a read that keeps making progress stops at the ceiling of 30 bounds.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// progressAnchorDir is a real anchor directory whose read reports progress
// every step, then either blocks the way a hung mount does (ignoring ctx)
// or never finishes while ctx lasts (a directory too large to read).
type progressAnchorDir struct {
	real    *auditanchor.Dir
	step    time.Duration
	steps   int // then block until the test ends; 0: progress until ctx ends
	release chan struct{}
}

func (p *progressAnchorDir) Dir() string { return p.real.Dir() }

func (p *progressAnchorDir) PublishAuditAnchor(ctx context.Context, a ports.AuditAnchor) (string, error) {
	return p.real.PublishAuditAnchor(ctx, a)
}

func (p *progressAnchorDir) AnchorPublished(ctx context.Context, a ports.AuditAnchor) (bool, error) {
	return p.real.AnchorPublished(ctx, a)
}

func (p *progressAnchorDir) ReadAuditAnchors(ctx context.Context) ([]ports.AuditAnchorFile, error) {
	for i := 0; p.steps == 0 || i < p.steps; i++ {
		if p.steps == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		time.Sleep(p.step)
		ports.ReportAuditAnchorReadProgress(ctx)
	}
	<-p.release
	return nil, errors.New("hung anchor directory released at the end of the test")
}

func progressDirVerification(t *testing.T, e *truncEnv, bound time.Duration, p *progressAnchorDir) *core.AuditVerifyReport {
	t.Helper()
	e.log(10, 0)
	_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(t, err)
	p.real = auditanchor.New(t.TempDir())
	p.release = make(chan struct{})
	t.Cleanup(func() { close(p.release) })
	e.core.SetAuditAnchorPublisher(p)
	e.core.SetAuditAnchorIOTimeout(bound)
	return returnsWithin(t, "the full verification", func() *core.AuditVerifyReport { return e.fullVerification(e.core) })
}

// A read that made progress and then blocks in one call is still cut off
// one bound after its last progress: not_proven, never valid.
func TestAnchorRead_StallsMidRead_FullVerificationNotProven(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		const bound = 200 * time.Millisecond
		start := time.Now()
		rep := progressDirVerification(t, e, bound, &progressAnchorDir{step: bound / 10, steps: 5})
		require.Equal(t, core.AuditVerifyStatusNotProven, rep.Status, "%s", rep.Reason)
		require.Contains(t, rep.NotProvenReason, "cannot be read")
		require.Contains(t, rep.NotProvenReason, "without progress")
		require.Less(t, time.Since(start), core.AuditAnchorIOTimeout, "cut off at the lowered bound, not the default")
	})
}

// A read that keeps making progress but never finishes stops at the ceiling
// (30 bounds), saying to prune the directory.
func TestAnchorRead_PastCeiling_FullVerificationNotProven(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		const bound = 100 * time.Millisecond
		rep := progressDirVerification(t, e, bound, &progressAnchorDir{step: bound / 10})
		require.Equal(t, core.AuditVerifyStatusNotProven, rep.Status, "%s", rep.Reason)
		require.Contains(t, rep.NotProvenReason, "cannot be read")
		require.Contains(t, rep.NotProvenReason, "prune the directory")
	})
}
