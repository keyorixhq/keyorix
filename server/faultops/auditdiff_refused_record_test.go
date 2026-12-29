package faultops

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// adRefusedRecord is a success row a REFUSED step legitimately writes: the
// record of an earlier gate of the same request that did pass (a re-auth),
// written before the step's own effect was refused. PHANTOM-AUDIT reads any
// success row of an unchanged mutating step as a claim of an effect, so on
// these steps it would flag the truthful gate record.
//
// A row is exact: one op key, one event type, and only on a step whose
// result is a refusal. The same event on a step that reports success, or any
// other success event on the refused step, is still a finding. It applies to
// steps of every generator: these hits come from sequences, where an earlier
// step leaves the state that makes this one refuse, and the single-step
// catalog survey (adKnownHits) cannot reproduce them. Liveness is checked by
// driving each row's own sequence (TestAuditDiffRefusedRecords_ExactAndLive),
// not by the survey.
type adRefusedRecord struct {
	Key    string
	Event  string
	Seed   []byte // a FuzzAuditStateDiff input whose sequence produces the hit
	Reason string
}

// adRefusedRecords is filled by registerAuditDiffRefusedRecord, one file per
// row (auditdiff_refused_record_entry_*_test.go).
var adRefusedRecords []adRefusedRecord

func registerAuditDiffRefusedRecord(r adRefusedRecord) {
	if r.Key == "" || r.Event == "" || len(r.Seed) == 0 || r.Reason == "" {
		panic("registerAuditDiffRefusedRecord: incomplete row for " + r.Key)
	}
	if slices.ContainsFunc(adRefusedRecords, func(x adRefusedRecord) bool { return x.Key == r.Key && x.Event == r.Event }) {
		panic("registerAuditDiffRefusedRecord: duplicate row " + r.Key + "|" + r.Event)
	}
	adRefusedRecords = append(adRefusedRecords, r)
}

// adRefusedRecordKnown reports whether f, a finding of a step that answered
// success == succeeded, is a registered gate record of a refused step.
func adRefusedRecordKnown(f adFinding, succeeded bool) bool {
	if f.Class != adPhantomAudit || succeeded {
		return false
	}
	return slices.ContainsFunc(adRefusedRecords, func(r adRefusedRecord) bool {
		return r.Key == f.Key && r.Event == f.Event
	})
}

// TestAuditDiffRefusedRecords_ExactAndLive drives every adRefusedRecords row's
// own sequence and checks, on the real observation of its step:
//
//   - live: the step is refused and its PHANTOM-AUDIT hit on the row's event is
//     still produced (a row that stops hitting is stale: remove it);
//   - green: with the row, the sequence has no unregistered finding;
//   - red without the row: the same sequence reports the hit;
//   - red when worse: the same observation reported as a SUCCESS is a finding
//     (a success answer with no effect is exactly what PHANTOM-AUDIT is for),
//     and so is a second success event planted on the refused step.
func TestAuditDiffRefusedRecords_ExactAndLive(t *testing.T) {
	if len(adRefusedRecords) == 0 {
		t.Fatal("no adRefusedRecords rows registered: the test checks nothing")
	}
	for _, r := range adRefusedRecords {
		t.Run(r.Key+"|"+r.Event, func(t *testing.T) {
			ctx := context.Background()
			w := newFaultWorld(t, nil)
			steps, err := adSequence(ctx, w, r.Seed)
			if err != nil {
				t.Fatalf("the row's seed builds no sequence: %v", err)
			}
			var obs []adObservation
			for _, s := range steps {
				o, err := adObserve(ctx, w, s)
				if err != nil {
					t.Fatalf("step %s of the row's seed not observable: %v", s.Key, err)
				}
				obs = append(obs, o)
			}
			idx := slices.IndexFunc(obs, func(o adObservation) bool { return o.Step.Key == r.Key })
			if idx < 0 {
				t.Fatalf("the row's seed never runs %s", r.Key)
			}
			o := obs[idx]
			if o.Result.Success {
				t.Fatalf("live: %s answered success (%q): the row's premise, a refused step, is gone; remove the row", r.Key, o.Result.Detail)
			}
			hit := func(fs []adFinding) bool {
				return slices.ContainsFunc(fs, func(f adFinding) bool {
					return f.Class == adPhantomAudit && f.Key == r.Key && f.Event == r.Event
				})
			}
			if !hit(adClassify(o)) {
				t.Fatalf("live: %s no longer writes a success %s while refused (findings %v): remove the row", r.Key, r.Event, adClassify(o))
			}

			gw, gs := newSeedWorld(t, r.Seed)
			if _, unknown := adRunSteps(ctx, t, gw, gs); len(unknown) > 0 {
				t.Errorf("green: the row's sequence still reports %v", unknown)
			}

			saved := adRefusedRecords
			adRefusedRecords = slices.DeleteFunc(slices.Clone(saved), func(x adRefusedRecord) bool { return x.Key == r.Key && x.Event == r.Event })
			rw, rs := newSeedWorld(t, r.Seed)
			_, unknown := adRunSteps(ctx, t, rw, rs)
			adRefusedRecords = saved
			if !hit(unknown) {
				t.Errorf("red without the row: the sequence reports no %s hit on %s (%v); the row is not load-bearing", r.Event, r.Key, unknown)
			}

			succeeded := o
			succeeded.Result.Success = true
			succeeded.Result.Detail = strings.Replace(o.Result.Detail, "HTTP 400", "HTTP 200", 1)
			for _, f := range adClassify(succeeded) {
				if f.Class == adPhantomAudit && f.Event == r.Event && adRefusedRecordKnown(f, succeeded.Result.Success) {
					t.Errorf("red when worse: a success answer with no effect was accepted: %v", f)
				}
			}
			planted := o
			planted.Audit = append(slices.Clone(o.Audit), adAuditRow{ID: 1 << 30, EventType: "webauthn.registered", Success: adTrue(), UserID: o.Audit[0].UserID, ActorType: "user"})
			worse := slices.ContainsFunc(adClassify(planted), func(f adFinding) bool {
				return f.Class == adPhantomAudit && f.Event == "webauthn.registered" && !adRefusedRecordKnown(f, planted.Result.Success)
			})
			if !worse {
				t.Error("red when worse: a second success event on the refused step was accepted")
			}
		})
	}
}

// newSeedWorld builds a fresh world and seed's steps over it.
func newSeedWorld(t *testing.T, seed []byte) (*faultWorld, []adStep) {
	t.Helper()
	w := newFaultWorld(t, nil)
	steps, err := adSequence(context.Background(), w, seed)
	if err != nil {
		t.Fatalf("seed builds no sequence: %v", err)
	}
	return w, steps
}
