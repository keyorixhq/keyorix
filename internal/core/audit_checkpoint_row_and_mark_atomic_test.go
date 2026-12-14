package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// AUDIT-LOCK-TAILS-1 item 2: a checkpoint row and the high-water mark it raises
// commit together (commitAuditCheckpoint). Before, the row committed on its own,
// so a lost acknowledgement of that write (or a failed mark write) left a signed
// checkpoint above the anti-rollback mark until the next checkpoint write
// (TestPartialCommit_AuditCheckpointLostAckLeavesHighWaterBehind pinned it).
//
// Each case faults one storage call of one checkpoint write and then checks the
// one property that matters: the stored mark certifies exactly the newest
// checkpoint, so the faulted write left either the state before it or the state
// after it, never a row without its mark.
func TestAuditCheckpoint_RowAndHighWaterCommitTogether(t *testing.T) {
	type writer struct {
		name  string
		write func(ctx context.Context, c *KeyorixCore) error
	}
	writers := []writer{
		{"full", func(ctx context.Context, c *KeyorixCore) error {
			_, _, err := c.WriteAuditCheckpoint(ctx)
			return err
		}},
		{"incremental", func(ctx context.Context, c *KeyorixCore) error {
			_, _, err := c.WriteAuditCheckpointIncremental(ctx)
			return err
		}},
	}
	cases := []struct {
		name   string
		method string
		kind   faultstorage.FaultKind
		// committed: the faulted write must leave the new checkpoint and its mark.
		committed bool
	}{
		// The row's write commits but its acknowledgement is lost: inside the
		// transaction that error rolls the row back with the mark.
		{"row-lost-ack", "CreateAuditCheckpoint", faultstorage.KindEffectThenError, false},
		{"row-error", "CreateAuditCheckpoint", faultstorage.KindError, false},
		// The mark's compare-and-set fails after the row was written.
		{"mark-error", "CompareAndSetSystemMetadata", faultstorage.KindError, false},
		// The whole commit lands and only its acknowledgement is lost.
		{"commit-lost-ack", "WithTransaction", faultstorage.KindEffectThenError, true},
	}
	for _, w := range writers {
		for _, tc := range cases {
			t.Run(w.name+"/"+tc.name, func(t *testing.T) {
				fcRun(t, func(t *testing.T, e *fcEnv) {
					ctx := context.Background()
					fcCertify(t, e)
					fs := faultstorage.NewFaultyStorage(e.c.storage, nil)
					p := atomicCkptCore(e, fs, w.name == "incremental")
					logIncrEvents(t, p, e.clk, 2)

					beforeRows := untrustedCheckpoints(t, e.db)
					beforeMark := untrustedMeta(t, e.db, auditHighWaterKey)
					requireMarkCertifiesNewest(t, p, e, "precondition")

					fs.Arm(&faultstorage.FaultSpec{Method: tc.method, NthCall: 1, Kind: tc.kind, Err: errors.New("injected")})
					err := w.write(ctx, p)
					require.True(t, fs.Fired(), "premise: the %s fault must fire", tc.method)
					requireFaultHitTheCheckpointWrite(t, fs.Calls(), tc.method)
					require.Error(t, err, "the faulted write reports a failure")

					requireMarkCertifiesNewest(t, p, e, "after the faulted write")
					if tc.committed {
						require.Equal(t, beforeRows+1, untrustedCheckpoints(t, e.db), "the checkpoint committed")
						require.NotEqual(t, beforeMark, untrustedMeta(t, e.db, auditHighWaterKey), "the mark advanced with it")
					} else {
						require.Equal(t, beforeRows, untrustedCheckpoints(t, e.db), "no checkpoint row without its mark")
						require.Equal(t, beforeMark, untrustedMeta(t, e.db, auditHighWaterKey), "the mark is unchanged")
					}

					// The next write starts from a consistent state and certifies.
					fs.Arm(nil)
					require.NoError(t, w.write(ctx, p))
					requireMarkCertifiesNewest(t, p, e, "after the next write")
				})
			})
		}
	}
}

// atomicCkptCore is restartCore over any storage (here the fault wrapper).
func atomicCkptCore(e *fcEnv, s storage.Storage, incremental bool) *KeyorixCore {
	c := NewKeyorixCore(s)
	c.now = e.clk.now
	c.SetAuditCheckpointKey([]byte("reanchor-test-key-32-bytes-long"), "v1")
	if incremental {
		c.SetAuditIncrementalVerification(24*time.Hour, 3)
		c.auditVerifyMinWidth = 1
	}
	c.SeedAuditWatermark(context.Background())
	return c
}

// requireMarkCertifiesNewest: the stored, authentic high-water mark names the
// newest checkpoint's length and head.
func requireMarkCertifiesNewest(t *testing.T, c *KeyorixCore, e *fcEnv, when string) {
	t.Helper()
	var newest models.AuditCheckpoint
	require.NoError(t, e.db.Order("id DESC").First(&newest).Error)
	mark, sig, ok := c.parseAuditHighWaterBound(untrustedMeta(t, e.db, auditHighWaterKey))
	require.True(t, ok, "%s: the stored high-water mark parses", when)
	require.True(t, c.checkpointSigMatches(mark, sig), "%s: the stored high-water mark is authentic", when)
	require.Equal(t, newest.ChainedEvents, mark.ChainedEvents, "%s: the mark certifies the newest checkpoint's length", when)
	require.Equal(t, newest.HeadID, mark.HeadID, "%s: the mark certifies the newest checkpoint's head", when)
}

// requireFaultHitTheCheckpointWrite: the fault fired on the checkpoint write
// itself, not on an unrelated call of the same method. A WithTransaction fault
// must be the transaction whose next call creates the checkpoint; any other
// fault must come at or after the checkpoint row's write.
func requireFaultHitTheCheckpointWrite(t *testing.T, calls []faultstorage.CallRecord, method string) {
	t.Helper()
	fired := -1
	for i, c := range calls {
		if c.Fired {
			fired = i
			break
		}
	}
	require.GreaterOrEqual(t, fired, 0, "premise: a call fired")
	require.Equal(t, method, calls[fired].Method)
	switch method {
	case "WithTransaction":
		require.Less(t, fired+1, len(calls), "premise: the faulted transaction made a call")
		require.Equal(t, "CreateAuditCheckpoint", calls[fired+1].Method,
			"premise: the faulted transaction is the checkpoint's (on a build without it, the fault hits another transaction)")
	case "CreateAuditCheckpoint":
	default:
		row := false
		for _, c := range calls[:fired] {
			row = row || c.Method == "CreateAuditCheckpoint"
		}
		require.True(t, row, "premise: the %s fault comes after the checkpoint row's write", method)
	}
}
