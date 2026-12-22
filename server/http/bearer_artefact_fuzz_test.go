// bearer_artefact_fuzz_test.go — KBEARER-1: the fuzz target of the bearer
// artefact oracle (docs/fuzzing/bearer-artefacts.md).
//
// The engine chooses the artefact kind, a mutation family and index from the
// derived list (bearer_artefact_mutator_test.go), or, in the free-form mode, a
// splice of up to 16 engine-chosen bytes at an engine-chosen position of the
// issued value. Each copy is judged by the same oracle as the unit test.
//
// What it does NOT verify beyond the unit oracle: nothing new is checked; it
// only searches more shapes. Consuming kinds (MFA challenge) have no
// non-consuming liveness probe, so non-consumption of the original is checked
// by the unit test, not here.
package http

import (
	"testing"
)

func FuzzBearerArtefactMutation(f *testing.F) {
	e := newBearerEnv(f)
	kinds := bearerKinds()
	runs := make([]*bearerRun, len(kinds))
	for i, k := range kinds {
		runs[i] = prepareBearerRun(e, k)
	}
	for i := range kinds {
		f.Add(uint8(i), uint8(0), uint16(0), []byte(nil))
		f.Add(uint8(i), uint8(3), uint16(5), []byte("A"))
	}
	f.Fuzz(func(t *testing.T, kindSel, famSel uint8, idx uint16, extra []byte) {
		e.tb = t
		ki := int(kindSel) % len(kinds)
		r := runs[ki]
		if r.kind.valid != nil && !r.kind.valid(e, r.s) {
			// Repair the state, not the verdict: a previous input on this
			// worker (or the minimiser replaying inputs) spent the original
			// legitimately, e.g. by delivering it unchanged.
			r = prepareBearerRun(e, r.kind)
			runs[ki] = r
		}
		var m bearerMutation
		if famSel%4 == 3 {
			if len(extra) > 16 {
				extra = extra[:16]
			}
			tok := r.s.value
			at := int(idx) % (len(tok) + 1)
			end := min(at+int(famSel>>2)%4, len(tok))
			m = bearerMutation{"fuzz", "splice", tok[:at] + string(extra) + tok[end:]}
		} else {
			m = r.muts[(int(famSel)*131+int(idx))%len(r.muts)]
		}
		v := m.Value
		got := r.kind.send(e, r.s, &v)
		if !got.deliverable {
			return
		}
		if verdict, class := r.judge(m, got); verdict != "" {
			t.Fatalf("%s: %s", r.kind.name, verdict)
		} else if class == "equivalent" && got.resp.Status < 400 && r.kind.valid != nil && !r.kind.valid(e, r.s) {
			// an accepted transport-level equivalent spent a rotating original
			runs[ki] = prepareBearerRun(e, r.kind)
			return
		}
		if r.kind.valid != nil && !r.kind.valid(e, r.s) {
			st, body := e.apiJSON("GET", "/api/v1/auth/profile", r.s.value, nil)
			t.Fatalf("%s: a refused copy (%s/%s) left the original dead (answer now %d %s; copy answered %s)", r.kind.name, m.Family, m.Name, st, body, got.resp)
		}
	})
}
