package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// gatherWindow sets the gather window for the flushers one test starts; set
// it before the store, since a flusher copies it when its run starts. A long
// window turns any wait that should not happen into a hang the test deadline
// reports, so the tests assert no wall-clock bound (CI-PARITY).
func gatherWindow(t *testing.T, d time.Duration) {
	t.Helper()
	auditStrictGatherWindowForTest = d
	t.Cleanup(func() { auditStrictGatherWindowForTest = 0 })
}

// testGather is a flusher's gather state with the production tunables and
// window (0 = computed from the cycle). Unit tests set the window here, not
// through the global a live flusher may be reading.
func testGather(depth int, window time.Duration) *auditStrictGather {
	return &auditStrictGather{depth: depth, maxWait: auditStrictGatherMax, minCycle: auditStrictGatherMinCycle, testWindow: window}
}

func gatherItems(n int) []*auditBatchItem {
	items := make([]*auditBatchItem, n)
	for i := range items {
		items[i] = &auditBatchItem{}
	}
	return items
}

// A lone caller never waits: its batch holds the target of one at once.
func TestAuditStrictGather_LoneCallerDoesNotWait(t *testing.T) {
	g := testGather(1, time.Hour)
	g.sending(1)
	g.idle(0)
	require.Equal(t, 1, g.target)
	require.Len(t, g.collect(make(chan *auditBatchItem), gatherItems(1)), 1)
}

// The first batch of a run, and a batch after a pause, never wait: the
// deadline is unset or passed, whatever the target.
func TestAuditStrictGather_NoWaitAfterDeadline(t *testing.T) {
	queue := make(chan *auditBatchItem)

	fresh := testGather(1, 0)
	require.Len(t, fresh.collect(queue, gatherItems(1)), 1)

	paused := testGather(1, 0)
	paused.target, paused.deadline = 50, time.Now().Add(-time.Millisecond)
	require.Len(t, paused.collect(queue, gatherItems(1)), 1)
}

// Released callers that come back before the deadline join one batch, and the
// batch closes as soon as it holds the target, not at the deadline.
func TestAuditStrictGather_ReturnersJoinOneBatch(t *testing.T) {
	g := testGather(1, time.Hour)
	g.sending(9)
	g.idle(1) // one item queued during the commit, nine callers released
	require.Equal(t, 10, g.target)

	queue := make(chan *auditBatchItem, 16)
	returners := gatherItems(9)
	go func() {
		for _, it := range returners {
			time.Sleep(100 * time.Microsecond)
			queue <- it
		}
	}()
	batch := g.collect(queue, gatherItems(1))
	require.Len(t, batch, 10)
	require.Equal(t, returners, batch[1:], "queue order changed")
	require.Empty(t, queue)
}

// The deadline is never later than auditStrictGatherMax after the release, and
// a batch that never reaches its target closes there with what it has.
func TestAuditStrictGather_WaitIsBounded(t *testing.T) {
	g := testGather(1, 0)
	g.sending(10)
	g.sentAt = time.Now().Add(-time.Hour) // a commit cycle far longer than the cap
	g.idle(0)
	// idle reads the clock before this does, so the bound holds without slack.
	require.False(t, g.deadline.After(time.Now().Add(auditStrictGatherMax)), "deadline beyond the cap")
	require.Len(t, g.collect(make(chan *auditBatchItem), gatherItems(1)), 1)
	require.False(t, time.Now().Before(g.deadline), "collect returned before the deadline without its target")
}

// The window is never longer than the commit cycle that released the callers
// (it is three quarters of it, capped).
func TestAuditStrictGather_WindowNotLongerThanCommitCycle(t *testing.T) {
	g := testGather(1, 0)
	g.sending(4)
	cycleStart := g.sentAt
	g.idle(0)
	// deadline = release + min(cap, release - cycleStart), so it lies within
	// twice the cycle of its start, whatever the cap.
	require.LessOrEqual(t, g.deadline.Sub(cycleStart), 2*time.Since(cycleStart))
}

// Only the batches whose callers can still be out count toward the target:
// the last one without pipelining, the last auditPipelineDepth with it. A
// caller released by an older batch is already back, so a run that sends
// batch after batch never sets a target its callers cannot reach.
func TestAuditStrictGather_TargetCountsOnlyOutstandingBatches(t *testing.T) {
	serial := testGather(1, 0)
	for range 5 {
		serial.sending(4)
	}
	serial.idle(1)
	require.Equal(t, 5, serial.target)

	pipelined := testGather(auditPipelineDepth, 0)
	for range 5 {
		pipelined.sending(4)
	}
	pipelined.idle(1)
	require.Equal(t, 4*auditPipelineDepth+1, pipelined.target)

	// idle forgets the batches it counted: the next target counts only later ones.
	pipelined.sending(3)
	pipelined.idle(0)
	require.Equal(t, 3, pipelined.target)
}

// A commit cycle shorter than auditStrictGatherMinCycle opens no window: on
// fast storage the flusher commits whatever is queued, as before.
func TestAuditStrictGather_FastCommitsNeverWait(t *testing.T) {
	g := testGather(1, 0)
	g.sending(10)
	g.sentAt = time.Now() // a commit cycle far shorter than the minimum
	g.idle(0)
	require.Equal(t, 10, g.target)
	require.False(t, g.deadline.After(time.Now()), "a fast cycle opened a window")
}

// One slow commit among fast ones opens no window: the decision uses the
// smoothed cycle, so a scheduling hiccup on fast storage does not make the
// next batch wait.
func TestAuditStrictGather_OneSlowCycleOpensNoWindow(t *testing.T) {
	g := testGather(1, 0)
	for range 8 {
		g.sending(10)
		g.sentAt = time.Now() // fast cycles
		g.idle(0)
	}
	g.sending(10)
	g.sentAt = time.Now().Add(-2 * auditStrictGatherMinCycle) // one slow cycle
	g.idle(0)
	require.False(t, g.deadline.After(time.Now()), "one slow cycle opened a window")
}

// A wait that runs to its deadline turns waiting off for the next
// auditStrictGatherBackoff cycles, then waiting resumes.
func TestAuditStrictGather_MissedWaitBacksOff(t *testing.T) {
	g := testGather(1, 0)
	g.target, g.deadline = 5, time.Now().Add(time.Millisecond)
	require.Len(t, g.collect(make(chan *auditBatchItem), gatherItems(1)), 1)
	require.Equal(t, auditStrictGatherBackoff, g.skip)

	g.testWindow = time.Hour
	for range auditStrictGatherBackoff {
		g.sending(5)
		g.idle(0)
		require.Len(t, g.collect(make(chan *auditBatchItem), gatherItems(1)), 1, "waited during backoff")
	}
	g.sending(5)
	g.idle(0)
	require.True(t, g.deadline.After(time.Now().Add(time.Minute)), "waiting did not resume after the backoff")
}

// idle without a batch sent since the last call keeps the earlier deadline:
// the flusher's idle re-check loop cannot reopen a window for a later caller.
func TestAuditStrictGather_IdleWithoutSendKeepsDeadline(t *testing.T) {
	g := testGather(1, 0)
	g.sending(5)
	g.idle(0)
	deadline := g.deadline
	g.idle(3)
	require.Equal(t, deadline, g.deadline)
	require.Equal(t, 5, g.target)
}

// SQLite and a store without a database never gather; a nil state is inert.
func TestAuditStrictGather_SQLiteNeverGathers(t *testing.T) {
	require.Nil(t, newAuditChainTestStore(t).newAuditStrictGather(false), "SQLite store gathers")
	require.Nil(t, (&LocalStorage{}).newAuditStrictGather(true), "store without a db gathers")
	var nilGather *auditStrictGather
	nilGather.sending(3)
	nilGather.idle(3)
	require.Len(t, nilGather.collect(make(chan *auditBatchItem), gatherItems(2)), 2)
}

// On Postgres only strict durability without a linger window gathers.
func TestAuditStrictGather_PostgresStrictOnly(t *testing.T) {
	ls, _ := pipelinePGStore(t)
	require.NotNil(t, ls.newAuditStrictGather(true), "strict Postgres store does not gather")
	ls.SetAuditSkipDurableSync(true)
	require.Nil(t, ls.newAuditStrictGather(true), "standard durability gathers")
	ls.SetAuditSkipDurableSync(false)
	ls.SetAuditFlusherLingerWindow(time.Millisecond)
	require.Nil(t, ls.newAuditStrictGather(true), "a store with a linger window gathers")
}

// Through the real flusher on Postgres: closed-loop callers released by one
// commit share the next one. Each of n callers makes rounds audited calls back
// to back; after the first rounds settle, every commit (rows sharing an xmin)
// holds all n callers' rows. The window is long (gatherWindow) so the result
// does not depend on how fast a caller comes back; the chain must verify.
func TestAuditStrictGather_FlusherJoinsReleasedCallers_Postgres(t *testing.T) {
	// Far longer than a caller takes to come back. The last batch of the run
	// waits it out once: a caller one round ahead of the rest has finished.
	gatherWindow(t, time.Second)
	ls, _ := pipelinePGStore(t)
	const n, rounds = 4, 20
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, n*rounds)
	for c := range n {
		wg.Go(func() {
			for r := range rounds {
				node := uint(100 + c)
				e := &models.AuditEvent{EventType: "secret.read", SecretNodeID: &node, Description: fmt.Sprintf("gather %d/%d", c, r), EventTime: time.Now()}
				l := &models.SecretAccessLog{SecretNodeID: node, Action: "read", AccessTime: time.Now()}
				if err := ls.LogAuditEventWithAccessLog(ctx, e, l); err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	var sizes []int
	require.NoError(t, ls.db.Raw("SELECT count(*) FROM audit_events GROUP BY xmin::text").Scan(&sizes).Error)
	total, full := 0, 0
	for _, s := range sizes {
		total += s
		if s == n {
			full++
		}
	}
	require.Equal(t, n*rounds, total)
	// The first commits of the run split the callers (the first batch never
	// waits); after that each commit carries all of them.
	require.GreaterOrEqual(t, full, rounds-3, "commits did not carry all %d released callers: sizes %v", n, sizes)
	v, err := ls.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	require.True(t, v.Valid, v.Reason)
}
