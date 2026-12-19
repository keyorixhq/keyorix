package linearize

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anishathalye/porcupine"
)

// op builds a history entry: client c, interval [call, ret].
func op(c int, call, ret int64, in any, out string) porcupine.Operation {
	return porcupine.Operation{ClientId: c, Input: in, Call: call, Output: out, Return: ret}
}

func TestCheck_Models(t *testing.T) {
	cases := []struct {
		name  string
		model porcupine.Model
		hist  []porcupine.Operation
		want  Verdict
	}{
		// Set: two overlapping creates of one unique key.
		{"set/one-create-wins", SetModel(false), []porcupine.Operation{
			op(0, 0, 10, SetCreate, "created"), op(1, 1, 11, SetCreate, "exists"), op(2, 20, 21, SetProbe, "present"),
		}, Linearizable},
		{"set/planted-two-creates-win", SetModel(false), []porcupine.Operation{
			op(0, 0, 10, SetCreate, "created"), op(1, 1, 11, SetCreate, "created"),
		}, Violation},
		{"set/planted-untyped-loser", SetModel(false), []porcupine.Operation{
			op(0, 0, 10, SetCreate, "created"), op(1, 1, 11, SetCreate, Unexpected(errors.New("UNIQUE constraint failed"))),
		}, Violation},
		{"set/planted-lost-create", SetModel(false), []porcupine.Operation{
			op(0, 0, 10, SetCreate, "created"), op(1, 20, 21, SetProbe, "absent"),
		}, Violation},
		// Delete vs read: a read overlapping the delete may see either state; a
		// read invoked after the delete returned must not see the key.
		{"set/read-overlaps-delete", SetModel(true), []porcupine.Operation{
			op(0, 0, 10, SetDelete, "deleted"), op(1, 5, 15, SetProbe, "present"), op(2, 20, 21, SetProbe, "absent"),
		}, Linearizable},
		{"set/planted-read-after-delete", SetModel(true), []porcupine.Operation{
			op(0, 0, 10, SetDelete, "deleted"), op(1, 11, 15, SetProbe, "present"),
		}, Violation},
		{"set/planted-double-delete", SetModel(true), []porcupine.Operation{
			op(0, 0, 10, SetDelete, "deleted"), op(1, 1, 11, SetDelete, "deleted"),
		}, Violation},
		// Decision: approve vs reject.
		{"decision/reject-wins", DecisionModel(), []porcupine.Operation{
			op(0, 0, 10, DecideApprove, "refused"), op(1, 1, 5, DecideReject, "ok"),
			op(2, 2, 3, DecideGrant, "denied"), op(3, 20, 21, DecideState, "rejected"),
		}, Linearizable},
		{"decision/planted-both-win", DecisionModel(), []porcupine.Operation{
			op(0, 0, 10, DecideApprove, "ok"), op(1, 1, 11, DecideReject, "ok"),
		}, Violation},
		// The #2407 shape: the approval lost, yet a concurrent check saw its grant.
		{"decision/planted-grant-seen-from-lost-approval", DecisionModel(), []porcupine.Operation{
			op(0, 0, 10, DecideApprove, "refused"), op(1, 1, 11, DecideReject, "ok"),
			op(2, 2, 3, DecideGrant, "granted"), op(3, 20, 21, DecideState, "rejected"),
		}, Violation},
		{"decision/planted-grant-without-state", DecisionModel(), []porcupine.Operation{
			op(0, 0, 10, DecideApprove, "ok"), op(1, 20, 21, DecideGrant, "denied"),
		}, Violation},
		// Revocable: revoke vs use.
		{"revocable/use-overlaps-revoke", RevocableModel(), []porcupine.Operation{
			op(0, 0, 10, Revoke, "revoked"), op(1, 5, 15, Use, "allowed"), op(2, 1, 11, Revoke, "absent"),
		}, Linearizable},
		{"revocable/planted-use-after-revoke", RevocableModel(), []porcupine.Operation{
			op(0, 0, 10, Revoke, "revoked"), op(1, 11, 12, Use, "allowed"),
		}, Violation},
		{"revocable/planted-absent-while-live", RevocableModel(), []porcupine.Operation{
			op(0, 0, 10, Revoke, "absent"),
		}, Violation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, report := Check(tc.model, tc.hist, 2*time.Second)
			if got != tc.want {
				t.Fatalf("verdict %d, want %d\n%s", got, tc.want, report)
			}
			if got == Violation && !strings.Contains(report, "client 0") {
				t.Fatalf("violation report does not list the history:\n%s", report)
			}
		})
	}
}

// The recorder keeps real-time order: an operation started after another returned
// is recorded with a later call time, so a planted stale read is caught end to end.
func TestRecorder_ConcurrentAndOrdered(t *testing.T) {
	r := NewRecorder()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			r.Do("k", i, SetProbe, func() (any, bool) { return "absent", true })
		})
	}
	wg.Wait()
	r.Do("k", 9, SetCreate, func() (any, bool) { return "created", true })
	r.Do("k", 10, SetProbe, func() (any, bool) { return "absent", true }) // planted: stale after create returned
	r.Do("k", 11, SetDelete, func() (any, bool) { return nil, false })    // not recorded
	if got := len(r.History("k")); got != 10 {
		t.Fatalf("recorded %d ops, want 10", got)
	}
	if keys := r.Keys(); len(keys) != 1 || keys[0] != "k" {
		t.Fatalf("keys %v", keys)
	}
	if v, report := Check(SetModel(false), r.History("k"), 2*time.Second); v != Violation {
		t.Fatalf("planted stale probe not caught (verdict %d)\n%s", v, report)
	}
}

func TestCheck_EmptyHistory(t *testing.T) {
	if v, _ := Check(SetModel(false), nil, time.Second); v != Linearizable {
		t.Fatalf("empty history verdict %d", v)
	}
}
