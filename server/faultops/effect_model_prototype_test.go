// FIX-EFFECTS-MODEL-1 prototype (docs/fuzzing/effects-model-for-fault-oracles.md,
// option a). Test code only; checkOraclesReporting and every existing exemption
// table are untouched.
//
// Today a fault-injection run that lands an effect and then reports an error is
// accepted by one of ~9 bespoke tables (consumeFirstExemptions,
// opScopedBestEffortTables, effectThenErrorExclusion, ...), each with its own
// shape. This file shows ONE typed declaration, effectDecl, and ONE checker for the
// KFZ-2026-197 tuple (REST POST /api/v1/auth/mfa/stepup, CreateMFAStepUpGrant#1,
// effect-then-error): the grant row lands, the step-up is denied, the compensating
// action consumes the grant. The declaration says exactly which tables may change,
// by how much, and what must be true afterwards, and the checker rejects every
// other difference.
package faultops

import (
	"fmt"
	"slices"
	"sort"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// tableEffect is what one operation may leave behind in one table, whatever the
// reported outcome.
type tableEffect struct {
	maxAdded int      // rows that may be ADDED (pure addition; no row removed or edited)
	columns  []string // columns that may change in place (rows keep their identity)
	// post is a fact about the state AFTER, for a compensating action: it must hold
	// or the landed effect is a real leftover (a live grant). Nil: none.
	post func(in oracleInput) error
}

// effectDecl is one declared fact about one (op, method, nth, kind) tuple. Waiver
// is the by-design case (KFZ-2026-209): a decl with a waiver ref is reported as
// waived, never as passed, so the doc and the report can list it.
type effectDecl struct {
	id, ref    string
	op, method string
	nth        int
	kind       faultstorage.FaultKind
	tables     map[string]tableEffect
	outcomeLog bool // the outcome-log tables (audit, access log, notification) may differ
}

// declaredEffectViolations returns one line per difference between in.before and
// in.after that d does not declare. Empty means the run is exactly the declared
// effect.
func declaredEffectViolations(d effectDecl, in oracleInput) []string {
	var out []string
	names := make([]string, 0, len(in.before.Tables))
	for name := range in.before.Tables {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		b, a := in.before.Tables[name], in.after.Tables[name]
		if d.outcomeLog && isOutcomeLogTable(name) {
			continue
		}
		te, declared := d.tables[name]
		switch {
		case !declared:
			if a.Hash != b.Hash {
				out = append(out, fmt.Sprintf("undeclared-table-changed(%s)", name))
			}
		case len(te.columns) > 0:
			if len(a.Rows) != len(b.Rows) || rowsHashExcludingColumns(a.Rows, te.columns) != rowsHashExcludingColumns(b.Rows, te.columns) {
				out = append(out, fmt.Sprintf("declared-columns-exceeded(%s: more than %v changed)", name, te.columns))
			}
		default:
			if a.Hash != b.Hash && !pureRowAdditionAtMost(b, a, te.maxAdded) {
				out = append(out, fmt.Sprintf("declared-rows-exceeded(%s: not a pure addition of at most %d)", name, te.maxAdded))
			}
		}
		if declared && te.post != nil {
			if err := te.post(in); err != nil {
				out = append(out, fmt.Sprintf("post-condition-failed(%s: %v)", name, err))
			}
		}
	}
	return out
}

// effectDeclStepUpGrant is KFZ-2026-197: the grant write landed and the step-up was
// denied, so the TOTP step stays burned (it must not be replayable), the LoginAttempt
// slot is kept, and the grant the denied step-up landed is consumed by the undo.
var effectDeclStepUpGrant = effectDecl{
	id: "mfa-stepup-grant-landed-then-denied", ref: "KFZ-2026-197; keyorix#4841",
	op: "REST POST /api/v1/auth/mfa/stepup", method: "CreateMFAStepUpGrant", nth: 1,
	kind: faultstorage.KindEffectThenError,
	tables: map[string]tableEffect{
		"MFASecret":    {columns: []string{"LastUsedStep"}},
		"LoginAttempt": {maxAdded: 1},
		"MFAStepUpGrant": {maxAdded: 1, post: func(in oracleInput) error {
			live, err := stepUpLiveGrants(in)
			if err != nil || live != 0 {
				return fmt.Errorf("live grants = %d (err %v): the denied step-up left an elevation", live, err)
			}
			return nil
		}},
	},
	outcomeLog: true,
}

func driveStepUp197(t *testing.T) oracleInput {
	t.Helper()
	d := effectDeclStepUpGrant
	in, outcome, reason := driveFaultCase(t, d.op, d.method, d.nth, d.kind)
	if outcome != driveObserved {
		t.Fatalf("could not drive the tuple (%s: %s): a prototype that cannot run proves nothing", outcome, reason)
	}
	if in.result.Success {
		t.Fatal("the step-up reported success although its grant write reported failure")
	}
	return in
}

func cloneSnap(s dbSnapshot) dbSnapshot {
	c := dbSnapshot{Hash: s.Hash, Tables: make(map[string]tableSnapshot, len(s.Tables))}
	for k, v := range s.Tables {
		v.Rows = slices.Clone(v.Rows)
		c.Tables[k] = v
	}
	return c
}

// Green: the false positive passes. Red: without the declaration the same run is a
// finding under the oracle's own error-branch assumption (state unchanged apart from
// the outcome logs), so the declaration is what makes it pass.
func TestEffectDecl_197_FalsePositivePassesOnlyWithTheDeclaration(t *testing.T) {
	in := driveStepUp197(t)
	if hashExcluding(in.before, outcomeLogTables...) == hashExcluding(in.after, outcomeLogTables...) {
		t.Fatal("stale declaration: the denied step-up changed nothing outside the outcome logs, so there is no effect to declare")
	}
	if v := declaredEffectViolations(effectDeclStepUpGrant, in); len(v) > 0 {
		t.Fatalf("declared effect does not account for the real run: %v", v)
	}
	// The bare error-branch comparison (what oracle (a) assumes) is red, and every
	// table it flags outside the outcome logs is one the declaration names. A
	// declared table that no run changes any more is a stale entry.
	changed := 0
	for _, name := range diffTables(in.before, in.after) {
		if isOutcomeLogTable(name) {
			continue
		}
		if _, declared := effectDeclStepUpGrant.tables[name]; !declared {
			t.Fatalf("undeclared table %s changed; the declaration would have rejected the run", name)
		}
		changed++
	}
	if changed == 0 {
		t.Fatal("stale declaration: no declared table changed in the real run")
	}
}

// Red: planted real partial commits the declaration must not hide.
func TestEffectDecl_197_PlantedPartialCommitsStillFail(t *testing.T) {
	in := driveStepUp197(t)
	d := effectDeclStepUpGrant

	plant := func(name string, mutate func(*testing.T, *oracleInput), wantClass string) {
		t.Run(name, func(t *testing.T) {
			p := in
			p.before, p.after = cloneSnap(in.before), cloneSnap(in.after)
			mutate(t, &p)
			v := declaredEffectViolations(d, p)
			for _, line := range v {
				if len(line) >= len(wantClass) && line[:len(wantClass)] == wantClass {
					return
				}
			}
			t.Fatalf("planted defect %q not reported as %s, got %v", name, wantClass, v)
		})
	}
	addRow := func(in *oracleInput, table, row string) {
		ts := in.after.Tables[table]
		ts.Rows = append(ts.Rows, row)
		ts.Hash += "+planted"
		in.after.Tables[table] = ts
	}

	plant("the grant is still live (the undo never ran)", func(t *testing.T, p *oracleInput) {
		orig := stepUpLiveGrants
		stepUpLiveGrants = func(oracleInput) (int, error) { return 1, nil }
		t.Cleanup(func() { stepUpLiveGrants = orig })
	}, "post-condition-failed(MFAStepUpGrant")
	plant("two grant rows landed (cap is one)", func(t *testing.T, p *oracleInput) {
		addRow(p, "MFAStepUpGrant", `{"ID":98,"Purpose":"restricted_secret_read","UserID":1}`)
		addRow(p, "MFAStepUpGrant", `{"ID":99,"Purpose":"restricted_secret_read","UserID":1}`)
	}, "declared-rows-exceeded(MFAStepUpGrant")
	plant("a row landed in a table the op does not declare", func(t *testing.T, p *oracleInput) {
		for _, name := range sortedTableNames(p.after) {
			if _, declared := d.tables[name]; !declared && !isOutcomeLogTable(name) {
				addRow(p, name, `{"ID":99}`)
				return
			}
		}
		t.Fatal("no undeclared table to plant into")
	}, "undeclared-table-changed(")
	plant("a declared table loses a row (a delete behind the denial)", func(t *testing.T, p *oracleInput) {
		ts := p.after.Tables["MFASecret"]
		if len(ts.Rows) == 0 {
			t.Fatal("no MFASecret row to delete: the plant would prove nothing")
		}
		ts.Rows = ts.Rows[1:]
		ts.Hash += "+planted"
		p.after.Tables["MFASecret"] = ts
	}, "declared-columns-exceeded(MFASecret")
	plant("a row beyond the declared column changes", func(t *testing.T, p *oracleInput) {
		ts := p.after.Tables["MFASecret"]
		if len(ts.Rows) == 0 {
			t.Fatal("no MFASecret row")
		}
		ts.Rows[0] += ` `
		ts.Rows = append(ts.Rows, `{"ID":99}`)
		ts.Hash += "+planted"
		p.after.Tables["MFASecret"] = ts
	}, "declared-columns-exceeded(MFASecret")
}

func sortedTableNames(s dbSnapshot) []string {
	names := make([]string, 0, len(s.Tables))
	for n := range s.Tables {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
