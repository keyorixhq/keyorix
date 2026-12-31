// audit_restart_review_fault_test.go — AUDIT-RESTART-REVIEW-1: the segment
// restart (ApplyAuditSegmentRestart), its resume (ResumeAuditSegmentRestart)
// and a retention purge of a restarted chain (PurgeAuditLogs), each run once
// per storage call of its fault-free run with that one call failed: an error
// in place of the call, a panic (a process killed there: nothing after it
// runs, the open transaction never commits), or the call's effect landing
// and the error reported anyway (a lost acknowledgement, the transaction's
// commit included). After every fault a fresh core must find the chain in a
// state both verifiers agree on, no row written before the operation may be
// gone, and the documented recovery (a retry, or --resume-seal) must bring
// it to RESTARTED. An operation that reported success must have left the
// complete state. SQLite runs every kind at every call; PostgreSQL
// (KEYORIX_TEST_PG_DSN) the lost acknowledgement at every writing call
// (reviewFaults).
package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

var reviewFaultKinds = []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError}

// reviewFaults is the sweep of backend b at point p. An error or a panic in
// place of a call takes the same core path on both backends, so PostgreSQL
// (a fresh database per trial) runs only what differs there: the effect of a
// writing call, the transaction's commit included, landing with its
// acknowledgement lost. SQLite runs every kind at every point.
func reviewFaults(b olderReplicaBackend, p faultstorage.FaultPoint) []faultstorage.FaultKind {
	if b.name != "postgres" {
		return reviewFaultKinds
	}
	for _, read := range []string{"Get", "List", "Latest", "Max", "Verify", "Count", "Stream"} {
		if strings.HasPrefix(p.Method, read) {
			return nil
		}
	}
	return []faultstorage.FaultKind{faultstorage.KindEffectThenError}
}

// reviewFaultCore is a core over fs keyed and bound like restartDiff's.
func reviewFaultCore(fs *faultstorage.FaultyStorage, now func() time.Time) *KeyorixCore {
	c := NewKeyorixCore(fs)
	if now != nil {
		c.now = now
	}
	c.SetAuditCheckpointKey(restartDiffKey, "v1")
	setAuditDeployment(c, restartDiffDep)
	return c
}

// freshCore replaces f.c with a new core on f.db (the process after the
// fault: no in-memory state survives it).
func (f *restartDiff) freshCore(now func() time.Time) {
	c := NewKeyorixCore(store.NewLocalStorage(f.db))
	if now != nil {
		c.now = now
	}
	c.SetAuditCheckpointKey(restartDiffKey, "v1")
	setAuditDeployment(c, restartDiffDep)
	f.c = c
}

// rowIDs returns every audit_events id, ascending.
func (f *restartDiff) rowIDs() []uint {
	f.t.Helper()
	var ids []uint
	require.NoError(f.t, f.db.Model(&models.AuditEvent{}).Order("id").Pluck("id", &ids).Error)
	return ids
}

// faultPointsOf runs op once on a fresh world with nothing armed and returns
// its fault points; it fails the test above limit (the sweep is never
// truncated silently).
func faultPointsOf(t *testing.T, fs *faultstorage.FaultyStorage, op func() error, limit int) []faultstorage.FaultPoint {
	t.Helper()
	require.NoError(t, op())
	points := faultstorage.FaultPoints(fs.Calls())
	require.NotEmpty(t, points)
	require.LessOrEqual(t, len(points), limit, "the operation grew new storage calls: raise the bound on purpose")
	return points
}

// runFaulted arms spec on fs and runs op, recovering an injected panic.
func runFaulted(t *testing.T, fs *faultstorage.FaultyStorage, spec faultstorage.FaultSpec, op func() error) (err error, panicked bool) {
	t.Helper()
	fs.Arm(&spec)
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
			}
		}()
		err = op()
	}()
	require.True(t, fs.Fired(), "the armed fault did not fire: the trial tested nothing")
	return err, panicked
}

func faultName(p faultstorage.FaultPoint, k faultstorage.FaultKind) string {
	return fmt.Sprintf("%s-%d-%s", p.Method, p.Nth, k)
}

// requireRowsKept: every id in want is still in the table.
func (f *restartDiff) requireRowsKept(want []uint) {
	f.t.Helper()
	have := map[uint]bool{}
	for _, id := range f.rowIDs() {
		have[id] = true
	}
	for _, id := range want {
		require.True(f.t, have[id], "row #%d was written before the operation and is gone", id)
	}
}

// recoverRestart reads the state a faulted restart or resume left with a
// fresh core and completes it the documented way: nothing written, the
// restart is applied again; unfinished, --resume-seal completes it. ok: the
// faulted operation reported success, so the restart must already be
// complete.
func (f *restartDiff) recoverRestart(line, digest string, ok bool) {
	f.t.Helper()
	f.freshCore(nil)
	_, sealed, err := f.c.storage.GetSystemMetadata(f.ctx, auditSealsKey)
	require.NoError(f.t, err)
	p, err := f.c.AuditSegmentRestartUnfinished(f.ctx)
	require.NoError(f.t, err)
	switch {
	case !sealed:
		require.False(f.t, ok, "the restart reported success and wrote no record")
		f.agree(auditverify.VerdictBroken)
		_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
		require.NoError(f.t, err, "the restart applied again after a fault that wrote nothing")
	case p != nil:
		require.False(f.t, ok, "the restart reported success and is unfinished")
		f.requireUnfinished(digest)
		_, err := f.c.ResumeAuditSegmentRestart(f.ctx, digest)
		require.NoError(f.t, err, "--resume-seal completes the unfinished restart")
	}
	f.agree(auditverify.VerdictRestarted)
}

// TestRestartReview_ApplyRestart_EveryStorageFault: a fault at every storage
// call of the restart (steps 2 to 4 and the completion event; step 1 is the
// writer, below) leaves BROKEN, unfinished or RESTARTED, never a mix, and
// recovery always reaches RESTARTED with every earlier row kept.
func TestRestartReview_ApplyRestart_EveryStorageFault(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			world := func(t *testing.T) (*restartDiff, *faultstorage.FaultyStorage, func() error, string, string) {
				f := brokenAtFiveOn(t, b)
				line, digest := f.signedRestart(5)
				fs := faultstorage.NewFaultyStorage(store.NewLocalStorage(f.db), nil)
				c := reviewFaultCore(fs, nil)
				w := f.writer()
				return f, fs, func() error {
					_, err := c.ApplyAuditSegmentRestart(f.ctx, line, w)
					return err
				}, line, digest
			}
			_, fs, op, _, _ := world(t)
			points := faultPointsOf(t, fs, op, 400)
			t.Logf("restart: %d storage calls", len(points))
			for _, p := range points {
				for _, k := range reviewFaults(b, p) {
					t.Run(faultName(p, k), func(t *testing.T) {
						f, fs, op, line, digest := world(t)
						before := f.rowIDs()
						err, panicked := runFaulted(t, fs, faultstorage.FaultSpec{Method: p.Method, NthCall: p.Nth, Kind: k, Err: errors.New("injected")}, op)
						f.requireRowsKept(before)
						f.recoverRestart(line, digest, err == nil && !panicked)
						f.requireRowsKept(before)
					})
				}
			}
		})
	}
}

// TestRestartReview_ApplyRestart_WriterFaults is step 1 itself (the record
// and the genesis row, one transaction in the writer): refused before it
// runs, killed before it runs, or committed with the acknowledgement lost.
func TestRestartReview_ApplyRestart_WriterFaults(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			for _, k := range reviewFaultKinds {
				t.Run(k.String(), func(t *testing.T) {
					f := brokenAtFiveOn(t, b)
					line, digest := f.signedRestart(5)
					before := f.rowIDs()
					real := f.writer()
					w := func(ctx context.Context, rw AuditSegmentRestartWrite) (uint, error) {
						switch k {
						case faultstorage.KindError:
							return 0, errors.New("injected")
						case faultstorage.KindPanic:
							panic("injected")
						}
						_, err := real(ctx, rw)
						require.NoError(t, err)
						return 0, errors.New("injected: acknowledgement lost")
					}
					var err error
					panicked := false
					func() {
						defer func() { panicked = recover() != nil }()
						_, err = f.c.ApplyAuditSegmentRestart(f.ctx, line, w)
					}()
					require.True(t, panicked || err != nil, "a failed step 1 must not report success")
					f.requireRowsKept(before)
					f.recoverRestart(line, digest, false)
					f.requireRowsKept(before)
				})
			}
		})
	}
}

// TestRestartReview_Resume_EveryStorageFault: the restart stopped after step
// 1 (the record hook), then a fault at every storage call of the resume.
func TestRestartReview_Resume_EveryStorageFault(t *testing.T) {
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			world := func(t *testing.T) (*restartDiff, *faultstorage.FaultyStorage, func() error, string, string) {
				f := brokenAtFiveOn(t, b)
				line, digest := f.signedRestart(5)
				f.c.auditSealHook = func(s string) error {
					if s == "record" {
						return errors.New("injected crash")
					}
					return nil
				}
				_, err := f.c.ApplyAuditSegmentRestart(f.ctx, line, f.writer())
				require.Error(t, err)
				f.c.auditSealHook = nil
				f.events(2) // rows the server appended while unfinished
				fs := faultstorage.NewFaultyStorage(store.NewLocalStorage(f.db), nil)
				c := reviewFaultCore(fs, nil)
				return f, fs, func() error {
					_, err := c.ResumeAuditSegmentRestart(f.ctx, digest)
					return err
				}, line, digest
			}
			_, fs, op, _, _ := world(t)
			points := faultPointsOf(t, fs, op, 400)
			t.Logf("resume: %d storage calls", len(points))
			for _, p := range points {
				for _, k := range reviewFaults(b, p) {
					t.Run(faultName(p, k), func(t *testing.T) {
						f, fs, op, line, digest := world(t)
						before := f.rowIDs()
						err, panicked := runFaulted(t, fs, faultstorage.FaultSpec{Method: p.Method, NthCall: p.Nth, Kind: k, Err: errors.New("injected")}, op)
						f.requireRowsKept(before)
						f.recoverRestart(line, digest, err == nil && !panicked)
						f.requireRowsKept(before)
					})
				}
			}
		})
	}
}

// TestRestartReview_Purge_EveryStorageFault: a retention purge of a restarted
// chain that removes closed segment 1, its genesis row and the completion
// event (#1..#11), and one whose current segment carries a break it removes
// (rule 7). After a fault the purge removed all of its range or none of it,
// the rows after it are all kept, and the verdict is the fault-free one in
// both verifiers; a second purge then reaches the fault-free end state.
func TestRestartReview_Purge_EveryStorageFault(t *testing.T) {
	type purgeCase struct {
		name    string
		after   func(f *restartDiff)
		verdict auditverify.Verdict
		deleted int64
	}
	cases := []purgeCase{
		{"closed-segment", func(f *restartDiff) { f.events(2) }, auditverify.VerdictRestarted, 11},
		{"current-segment-break", func(f *restartDiff) {
			f.at = purgeRestartOld.Add(2 * time.Hour)
			f.events(2) // #12, #13: old
			f.at = purgeRestartRecent
			f.events(2) // #14, #15
			f.exec("UPDATE audit_events SET description = ? WHERE id = 12", "forged")
		}, auditverify.VerdictBroken, 13},
	}
	clock := func() time.Time { return purgeRestartNow }
	for _, b := range olderReplicaBackends {
		for _, pc := range cases {
			t.Run(b.name+"/"+pc.name, func(t *testing.T) {
				world := func(t *testing.T) (*restartDiff, *faultstorage.FaultyStorage, func() error, *int64) {
					f := purgeRestartCase(t, b, 9, purgeRestartOld.Add(time.Hour), pc.after)
					fs := faultstorage.NewFaultyStorage(store.NewLocalStorage(f.db), nil)
					c := reviewFaultCore(fs, clock)
					var deleted int64
					return f, fs, func() error {
						res, err := c.PurgeAuditLogs(f.ctx, AuditLogRetentionConfig{RetentionDays: 30})
						if res != nil {
							deleted = res.DeletedCount
						}
						return err
					}, &deleted
				}
				_, fs, op, deleted := world(t)
				points := faultPointsOf(t, fs, op, 400)
				require.Equal(t, pc.deleted, *deleted)
				t.Logf("purge: %d storage calls", len(points))
				for _, p := range points {
					for _, k := range reviewFaults(b, p) {
						t.Run(faultName(p, k), func(t *testing.T) {
							f, fs, op, deleted := world(t)
							before := f.rowIDs()
							err, panicked := runFaulted(t, fs, faultstorage.FaultSpec{Method: p.Method, NthCall: p.Nth, Kind: k, Err: errors.New("injected")}, op)
							ok := err == nil && !panicked
							var kept []uint
							for _, id := range before {
								if int64(id) > pc.deleted {
									kept = append(kept, id)
								}
							}
							f.requireRowsKept(kept)
							low := f.lowestID()
							require.True(t, low == 1 || int64(low) > pc.deleted, "the purge removed part of its range: lowest #%d", low)
							if ok && *deleted > 0 {
								require.Greater(t, int64(low), pc.deleted, "the purge reported %d deleted and the rows are there", *deleted)
							}
							f.freshCore(clock)
							f.agree(pc.verdict)
							f.purge(30)
							f.requireRowsKept(kept)
							r, _ := f.agree(pc.verdict)
							if pc.verdict == auditverify.VerdictBroken {
								require.NotNil(t, r.FirstBrokenID, "the purged break stays in force")
								assert.Equal(t, uint64(12), *r.FirstBrokenID)
							}
							assert.Greater(t, int64(f.lowestID()), pc.deleted)
						})
					}
				}
			})
		}
	}
}
