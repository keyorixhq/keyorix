package auditverify_test

// ANCHOR-TAILS-L6: an anchor directory on a hung mount (NFS that stopped
// answering) blocks open(2) and readdir(2) in the kernel, where no context
// reaches. Publication runs inside the checkpoint lock, so an unbounded call
// held the lock, and every checkpoint writer behind it, for as long as the
// mount hung; the online read had no bound either. The fake directory below
// blocks the way such a mount does: it ignores ctx until the test ends.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// hungDirWait is how long the tests wait for a call on the hung directory to
// come back: well past the server's bound (10s), far below "forever".
const hungDirWait = 30 * time.Second

// hungAnchorDir is a real anchor directory whose publication and/or read
// block until the test ends, ignoring ctx.
type hungAnchorDir struct {
	real                   *auditanchor.Dir
	release                chan struct{}
	hangPublish, hangRead  bool
	publishCalls, readCall atomic.Int32
}

func newHungAnchorDir(t *testing.T, hangPublish, hangRead bool) *hungAnchorDir {
	t.Helper()
	h := &hungAnchorDir{real: auditanchor.New(t.TempDir()), release: make(chan struct{}), hangPublish: hangPublish, hangRead: hangRead}
	t.Cleanup(func() { close(h.release) })
	return h
}

var _ ports.AuditAnchorPublisher = (*hungAnchorDir)(nil)

func (h *hungAnchorDir) Dir() string { return h.real.Dir() }

func (h *hungAnchorDir) PublishAuditAnchor(ctx context.Context, a ports.AuditAnchor) (string, error) {
	h.publishCalls.Add(1)
	if h.hangPublish {
		return "", h.hang()
	}
	return h.real.PublishAuditAnchor(ctx, a)
}

func (h *hungAnchorDir) AnchorPublished(ctx context.Context, a ports.AuditAnchor) (bool, error) {
	if h.hangPublish {
		return false, h.hang()
	}
	return h.real.AnchorPublished(ctx, a)
}

func (h *hungAnchorDir) ReadAuditAnchors(ctx context.Context) ([]ports.AuditAnchorFile, error) {
	h.readCall.Add(1)
	if h.hangRead {
		return nil, h.hang()
	}
	return h.real.ReadAuditAnchors(ctx)
}

// hang blocks until the test ends, then fails without touching the
// directory (its TempDir is being removed by then).
func (h *hungAnchorDir) hang() error {
	<-h.release
	return errors.New("hung anchor directory released at the end of the test")
}

// returnsWithin runs fn and fails the test when it has not returned after
// hungDirWait (fn is then left blocked until the directory is released).
func returnsWithin[T any](t *testing.T, what string, fn func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- fn() }()
	select {
	case v := <-done:
		return v
	case <-time.After(hungDirWait):
		t.Fatalf("%s was still blocked %s after it started: a hung anchor directory is not bounded", what, hungDirWait)
		panic("unreachable")
	}
}

type checkpointResult struct {
	wrote bool
	err   error
}

// A publication into a hung directory gives the checkpoint lock back within
// the bound: the checkpoint stands, the next checkpoint writer is not stuck
// behind it and does not add a second blocked call, and the verification
// reads not_proven, saying why.
func TestAnchorPublish_HungDirectory_CheckpointLockReleasedWithinBound(t *testing.T) {
	t.Parallel()
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		h := newHungAnchorDir(t, true, false)
		e.core.SetAuditAnchorPublisher(h)
		e.log(10, 0)

		r := returnsWithin(t, "the checkpoint write", func() checkpointResult {
			_, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
			return checkpointResult{wrote, err}
		})
		require.NoError(t, r.err, "a publication that does not finish never fails the checkpoint")
		require.True(t, r.wrote)
		require.Equal(t, int32(1), h.publishCalls.Load())

		e.log(3, 0)
		start := time.Now()
		r = returnsWithin(t, "the second checkpoint write", func() checkpointResult {
			_, wrote, err := e.core.WriteAuditCheckpoint(e.ctx)
			return checkpointResult{wrote, err}
		})
		require.NoError(t, r.err)
		require.True(t, r.wrote, "the checkpoint lock was given back")
		require.Less(t, time.Since(start), 5*time.Second, "while the first call is still blocked, the next one is refused at once, not waited for")
		require.Equal(t, int32(1), h.publishCalls.Load(), "no second call into the hung directory")

		rep, err := e.core.VerifyAuditChainIncremental(e.ctx)
		require.NoError(t, err)
		require.Equal(t, core.AuditVerifyStatusNotProven, rep.Status, "%s", rep.Reason)
		require.Contains(t, rep.NotProvenReason, "was not published since")
		require.Contains(t, rep.NotProvenReason, "an earlier operation on the anchor directory has not returned")
	})
}

// The online read of a hung directory ends within the bound: a full
// verification finishes and reads not_proven (never valid, never as if the
// directory were empty).
func TestAnchorRead_HungDirectory_FullVerificationNotProven(t *testing.T) {
	// Not parallel: a full verification takes the cross-replica advisory
	// lock (see rollback_anchor_dir_test.go).
	onEachBackend(t, func(t *testing.T, e *truncEnv) {
		e.log(10, 0)
		_, _, err := e.core.WriteAuditCheckpoint(e.ctx)
		require.NoError(t, err)
		h := newHungAnchorDir(t, false, true)
		e.core.SetAuditAnchorPublisher(h)

		rep := returnsWithin(t, "the full verification", func() *core.AuditVerifyReport { return e.fullVerification(e.core) })
		require.Positive(t, h.readCall.Load(), "test premise: the verification read the directory")
		require.Equal(t, core.AuditVerifyStatusNotProven, rep.Status, "%s", rep.Reason)
		require.Contains(t, rep.NotProvenReason, "cannot be read")
		require.Contains(t, rep.NotProvenReason, "did not finish within")
	})
}
