package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// AUDIT-ACCEPT-ATOMIC-1: the re-seal of `admin audit accept-loss` (and of the
// audit repairs, which share resealAuditCheckpoint) writes its checkpoint row
// and the high-water mark in one transaction, like commitAuditCheckpoint.
// Before, the row committed on its own and the mark followed in a later
// statement, so a fault between the two left a checkpoint signed under the new
// seal list above a stale mark.
//
// Each case faults one step of the re-seal and then checks that the stored mark
// still certifies exactly the newest checkpoint row (no row without its mark),
// and that a re-run of the command completes the acceptance.
func TestAcceptLoss_ResealRowAndHighWaterCommitTogether(t *testing.T) {
	cases := []struct {
		name string
		// method/kind fault the storage call; empty method crashes the
		// "checkpoint" seal step (after the row, before the mark) instead.
		method string
		kind   faultstorage.FaultKind
		// committed: the faulted write must leave the new checkpoint and its mark.
		committed bool
	}{
		{name: "crash-between-row-and-mark"},
		{name: "row-lost-ack", method: "CreateAuditCheckpoint", kind: faultstorage.KindEffectThenError},
		{name: "mark-error", method: "SetSystemMetadata", kind: faultstorage.KindError},
		{name: "commit-lost-ack", method: "WithTransaction", kind: faultstorage.KindEffectThenError, committed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fcRun(t, func(t *testing.T, e *fcEnv) {
				ctx := context.Background()
				fcCertify(t, e)
				fs := faultstorage.NewFaultyStorage(e.c.storage, nil)
				p := atomicCkptCore(e, fs, true)
				resume := sealDeleteRow(t, e, p, 3)
				plan, err := p.PlanAuditLossAcceptance(ctx, sealReq(resume))
				require.NoError(t, err)

				beforeRows := untrustedCheckpoints(t, e.db)
				beforeMark := untrustedMeta(t, e.db, auditHighWaterKey)
				requireMarkNamesNewestRow(t, e, "precondition")

				crash := errors.New("crash")
				p.auditSealHook = func(step string) error {
					switch {
					case step == "event" && tc.method != "":
						// Armed after the seal record and the in-chain event,
						// so the fault hits the re-seal's own call.
						fs.Arm(&faultstorage.FaultSpec{Method: tc.method, NthCall: 1, Kind: tc.kind, Err: errors.New("injected")})
					case step == "checkpoint" && tc.method == "":
						return crash
					}
					return nil
				}
				_, err = p.AcceptAuditLoss(ctx, plan)
				require.Error(t, err, "the faulted acceptance reports a failure")
				if tc.method == "" {
					require.ErrorIs(t, err, crash)
				} else {
					require.True(t, fs.Fired(), "premise: the %s fault must fire", tc.method)
					requireFaultHitTheCheckpointWrite(t, fs.Calls(), tc.method)
				}

				requireMarkNamesNewestRow(t, e, "after the faulted re-seal")
				if tc.committed {
					require.Equal(t, beforeRows+1, untrustedCheckpoints(t, e.db), "the re-seal checkpoint committed")
					require.NotEqual(t, beforeMark, untrustedMeta(t, e.db, auditHighWaterKey), "the mark was re-sealed with it")
				} else {
					require.Equal(t, beforeRows, untrustedCheckpoints(t, e.db), "no re-seal checkpoint row without its mark")
					require.Equal(t, beforeMark, untrustedMeta(t, e.db, auditHighWaterKey), "the mark is unchanged")
				}

				// The operator's re-run completes the acceptance.
				c := e.restart()
				again, err := sealResumePlan(t, c, sealReq())
				require.NoError(t, err)
				require.True(t, again.Resume, "the re-run resumes the recorded seal")
				_, err = c.AcceptAuditLoss(ctx, again)
				require.NoError(t, err)
				requireMarkNamesNewestRow(t, e, "after the re-run")
				assertSealed(t, e, e.restart(), 1)
			})
		})
	}
}

// requireMarkNamesNewestRow: the stored high-water mark names the newest
// checkpoint row (length, head and signature). Read from the database, not
// through a core, so it holds whatever seal list the two were signed under.
func requireMarkNamesNewestRow(t *testing.T, e *fcEnv, when string) {
	t.Helper()
	var newest models.AuditCheckpoint
	require.NoError(t, e.db.Order("id DESC").First(&newest).Error)
	mark, _, sig, ok := parseAuditHighWaterSealed(untrustedMeta(t, e.db, auditHighWaterKey))
	require.True(t, ok, "%s: the stored high-water mark parses", when)
	require.Equal(t, newest.ChainedEvents, mark.ChainedEvents, "%s: the mark certifies the newest checkpoint's length", when)
	require.Equal(t, newest.HeadID, mark.HeadID, "%s: the mark certifies the newest checkpoint's head", when)
	require.Equal(t, newest.HeadHash, mark.HeadHash, "%s: the mark certifies the newest checkpoint's head hash", when)
	require.Equal(t, newest.Signature, sig, "%s: the mark carries the newest checkpoint's signature", when)
}
