package auditanchor_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// ANCHOR-TAILS-L6: the reads of the anchor directory honour ctx. A read whose
// ctx has ended is an error, never an empty or partial list (an empty list
// would read as "nothing published", which the caller would act on).
func TestAnchorDirReads_EndedContext_ErrorNotEmptyList(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	files, err := auditverify.ReadAnchorDirContext(ctx, dir)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, files)
	require.Contains(t, err.Error(), dir)

	got, err := auditanchor.New(dir).ReadAuditAnchors(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, got)

	_, err = auditanchor.CheckAtStart(ctx, dir, time.Minute)
	require.Error(t, err, "a start-up check that cannot finish refuses the start")
	require.ErrorIs(t, err, context.Canceled)
	require.Contains(t, err.Error(), dir)

	warning, err := auditanchor.CheckAtStart(context.Background(), dir, time.Minute)
	require.NoError(t, err, "test premise: the same directory passes with a live ctx")
	require.Empty(t, warning)
}

// ANCHOR-TAILS-L6 review (MEDIUM-1): the start-up check gives up on a read
// that stops making progress, not on one that is merely long. The directory
// only grows, so a large directory on a slow mount that keeps answering must
// still start; a read stuck in one call must still refuse the start.
func TestCheckAtStart_LongReadStillProgressing_Passes(t *testing.T) {
	const stall = 100 * time.Millisecond
	auditanchor.SetReadAnchorDirForTest(t, func(_ context.Context, _ string, progress func()) error {
		for range 30 { // 3 times the stall bound in total, progress every stall/5
			time.Sleep(stall / 10)
			progress()
		}
		return nil
	})
	start := time.Now()
	warning, err := auditanchor.CheckAtStart(context.Background(), t.TempDir(), stall)
	require.NoError(t, err, "a read that keeps making progress is not a hung mount")
	require.Empty(t, warning)
	require.GreaterOrEqual(t, time.Since(start), 3*stall, "test premise: the read took longer than the stall bound")
}

func TestCheckAtStart_ReadStalls_RefusedWithinBound(t *testing.T) {
	const stall = 100 * time.Millisecond
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	auditanchor.SetReadAnchorDirForTest(t, func(_ context.Context, _ string, progress func()) error {
		progress()
		<-release // one call blocks the way a hung mount does: ctx does not reach it
		return context.Canceled
	})
	dir := t.TempDir()
	start := time.Now()
	_, err := auditanchor.CheckAtStart(context.Background(), dir, stall)
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
	require.Contains(t, err.Error(), "no progress for 100ms")
	require.Contains(t, err.Error(), dir)
}

func TestCheckAtStart_ReadPastCeiling_RefusedWithPruneHint(t *testing.T) {
	const stall = 100 * time.Millisecond
	auditanchor.SetReadAnchorDirForTest(t, func(ctx context.Context, _ string, progress func()) error {
		for ctx.Err() == nil { // progress for ever: a directory too large to finish
			time.Sleep(stall / 10)
			progress()
		}
		return ctx.Err()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*stall)
	defer cancel()
	_, err := auditanchor.CheckAtStart(ctx, t.TempDir(), stall)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Contains(t, err.Error(), "prune the directory")
}
