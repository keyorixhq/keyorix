package auditverify_test

// ANCHOR-TAILS-L6 review (MEDIUM-1): a read of the anchor directory is cut
// off one bound after its last progress report (a hung mount mid-read), and
// a read that keeps making progress stops at the ceiling of 30 bounds.
//
// Both run the bound on fakeAnchorClock (anchor_large_dir_test.go): the read
// moves fake time by a fixed step per progress report, so which bound ends it
// is decided by construction, not by how long a sleep took on a loaded
// machine (#6030; PastCeiling once ended on the stall bound under load).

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
// every step (moving clk by step), then either hangs the way a hung mount
// does (clk moves by hang without progress and the read blocks, ignoring
// ctx) or never finishes while ctx lasts (a directory too large to read).
type progressAnchorDir struct {
	real    *auditanchor.Dir
	clk     *fakeAnchorClock
	step    time.Duration
	steps   int // reports before the hang (0: hangs at once); progressUntilCtx: no hang
	hang    time.Duration
	release chan struct{}

	// stallTimerLate makes the reader run ahead of the bound's stall timer
	// (fakeAnchorClock.holdSecond), as it can on a loaded machine.
	stallTimerLate bool
}

// progressUntilCtx as progressAnchorDir.steps: report progress until ctx ends.
const progressUntilCtx = -1

func (p *progressAnchorDir) Dir() string { return p.real.Dir() }

func (p *progressAnchorDir) PublishAuditAnchor(ctx context.Context, a ports.AuditAnchor) (string, error) {
	return p.real.PublishAuditAnchor(ctx, a)
}

func (p *progressAnchorDir) AnchorPublished(ctx context.Context, a ports.AuditAnchor) (bool, error) {
	return p.real.AnchorPublished(ctx, a)
}

func (p *progressAnchorDir) ReadAuditAnchors(ctx context.Context) ([]ports.AuditAnchorFile, error) {
	// The bound's goroutine starts this read before it arms its stall timer:
	// move fake time only once the ceiling and the stall timer are both armed
	// (a hang before the first report otherwise races the timer's creation).
	p.clk.waitArmed(ctx, 2)
	for i := 0; p.steps == progressUntilCtx || i < p.steps; i++ {
		if p.steps == progressUntilCtx && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.clk.advance(p.step)
		ports.ReportAuditAnchorReadProgress(ctx)
		// Wait until the bound has re-armed its stall timer for this report
		// (or given up on the read), as clockedAnchorReader does: fake time
		// never runs ahead of the bound's goroutine.
		select {
		case <-p.clk.resets:
		case <-ctx.Done():
		case <-time.After(hungDirWait):
		}
	}
	p.clk.advance(p.hang)
	<-p.release
	return nil, errors.New("hung anchor directory released at the end of the test")
}

func progressDirVerification(t *testing.T, e *truncEnv, bound time.Duration, p *progressAnchorDir) *core.AuditVerifyReport {
	t.Helper()
	e.log(10, 0)
	_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
	require.NoError(t, err)
	p.real = auditanchor.New(t.TempDir())
	p.clk = newFakeAnchorClock()
	if p.stallTimerLate {
		p.clk.holdSecond = make(chan struct{})
	}
	p.release = make(chan struct{})
	t.Cleanup(func() { close(p.release) })
	e.core.SetAuditAnchorPublisher(p)
	e.core.SetAuditAnchorIOTimeout(bound)
	e.core.SetAuditAnchorClock(p.clk)
	return returnsWithin(t, "the full verification", func() *core.AuditVerifyReport { return e.fullVerification(e.core) })
}

// A read that made progress and then blocks in one call is still cut off
// one bound after its last progress: not_proven, never valid.
func TestAnchorRead_StallsMidRead_FullVerificationNotProven(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		const bound = 200 * time.Millisecond
		p := &progressAnchorDir{step: bound / 10, steps: 5, hang: bound}
		rep := progressDirVerification(t, e, bound, p)
		require.Equal(t, core.AuditVerifyStatusNotProven, rep.Status, "%s", rep.Reason)
		require.Contains(t, rep.NotProvenReason, "cannot be read")
		require.Contains(t, rep.NotProvenReason, "within 200ms without progress", "cut off at the lowered stall bound, not the default or the ceiling")
		require.Equal(t, 5*bound/10+bound, p.clk.elapsed(), "test premise: one bound passed without progress after the last report, and no more")
	})
}

// A read that hangs before its first progress report (the listing blocks)
// is cut off one bound after it started, not at the ceiling.
func TestAnchorRead_StallsBeforeFirstProgress_FullVerificationNotProven(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		const bound = 200 * time.Millisecond
		p := &progressAnchorDir{hang: bound}
		rep := progressDirVerification(t, e, bound, p)
		require.Equal(t, core.AuditVerifyStatusNotProven, rep.Status, "%s", rep.Reason)
		require.Contains(t, rep.NotProvenReason, "cannot be read")
		require.Contains(t, rep.NotProvenReason, "within 200ms without progress", "cut off at the lowered stall bound, not the ceiling")
		require.Equal(t, bound, p.clk.elapsed(), "test premise: exactly one bound passed, all of it without progress")
	})
}

// The same, with the reader forced to run before the bound has armed its stall
// timer (#6247: on a loaded machine the bound's goroutine got there second,
// the timer was armed a bound too late, and the verification hung until the
// test's own 30s limit). Fails without the waitArmed in ReadAuditAnchors.
func TestAnchorRead_StallsBeforeFirstProgress_ReaderRunsBeforeStallTimer(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		const bound = 200 * time.Millisecond
		p := &progressAnchorDir{hang: bound, stallTimerLate: true}
		rep := progressDirVerification(t, e, bound, p)
		require.Equal(t, core.AuditVerifyStatusNotProven, rep.Status, "%s", rep.Reason)
		require.Contains(t, rep.NotProvenReason, "within 200ms without progress", "cut off at the lowered stall bound, not the ceiling")
		require.Equal(t, bound, p.clk.elapsed(), "test premise: exactly one bound passed, all of it without progress")
	})
}

// A read that keeps making progress but never finishes stops at the ceiling
// (30 bounds), saying to prune the directory.
func TestAnchorRead_PastCeiling_FullVerificationNotProven(t *testing.T) {
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		const bound = 100 * time.Millisecond
		p := &progressAnchorDir{step: bound / 10, steps: progressUntilCtx}
		rep := progressDirVerification(t, e, bound, p)
		require.Equal(t, core.AuditVerifyStatusNotProven, rep.Status, "%s", rep.Reason)
		require.Contains(t, rep.NotProvenReason, "cannot be read")
		require.Contains(t, rep.NotProvenReason, "within 3s", "cut off at the ceiling of 30 lowered bounds")
		require.Contains(t, rep.NotProvenReason, "prune the directory")
		require.GreaterOrEqual(t, p.clk.elapsed(), 30*bound, "test premise: the read kept making progress up to the ceiling")
	})
}
