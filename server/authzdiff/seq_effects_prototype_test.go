// FIX-EFFECTS-MODEL-1 prototype (docs/fuzzing/effects-model-for-fault-oracles.md,
// option a). Test code only; nothing here is wired into runSeq or FuzzAuthzSeq.
//
// Today the sequence driver knows three facts about a step that the single-actor
// model cannot see, each as its own inline predicate in runSeq: a legacy role at
// a project (KFZ-2026-198, a `continue`), a revoke of an absent grant (KFZ-2026-208,
// revokeOfAbsentGrant) and a repeated grant (alreadyHeld). This file shows the
// same facts as ONE declared table that both says what every transport must
// answer and is checked against the answers, instead of skipping the step.
//
// The prototype covers two of the three (the third is a one-row addition).
package authzdiff

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
)

// stepAnswer is what every transport must answer when a declared precondition
// holds, whoever the actor is.
type stepAnswer string

const (
	answerNotFound   stepAnswer = "not-found"        // Denied on every transport, state unchanged
	answerClientFail stepAnswer = "client-error-400" // Other with a 4xx / InvalidArgument, state unchanged
)

// stepEffectDecl is one declared fact about a step kind. applies reads the core
// leg's state BEFORE the step (the state the model already reads), so a fact that
// an earlier step created is covered the same as one the fixture has from the start.
type stepEffectDecl struct {
	id      string // stable key; a waiver or a stale-entry report names it
	ref     string // provenance: the record or PR that established the behaviour
	kinds   []seqKind
	applies func(st seqStep, call *seqCall, db *gorm.DB) bool
	answer  stepAnswer
}

var stepEffectDecls = []stepEffectDecl{
	{
		id: "legacy-role-at-project", ref: "KFZ-2026-198; LEGACY-ROLES-GLOBAL-1",
		kinds:   []seqKind{skGrant, skRevoke},
		applies: func(st seqStep, _ *seqCall, _ *gorm.DB) bool { return legacyRoleAtProject(st.T, st.Role) },
		answer:  answerClientFail,
	},
	{
		id: "revoke-of-absent-grant", ref: "KFZ-2026-208; storage.ErrRoleNotAssigned",
		kinds: []seqKind{skRevoke},
		applies: func(_ seqStep, call *seqCall, db *gorm.DB) bool {
			if call.effect == nil {
				return false
			}
			gone, _ := call.effect(db) // the revoke's own effect query: the row it wants gone already is
			return gone
		},
		answer: answerNotFound,
	},
}

func declFor(st seqStep, call *seqCall, db *gorm.DB) *stepEffectDecl {
	for i := range stepEffectDecls {
		d := &stepEffectDecls[i]
		for _, k := range d.kinds {
			if k == st.Kind && d.applies(st, call, db) {
				return d
			}
		}
	}
	return nil
}

// runDeclaredSteps is the step-level part of runSeq (O-S and O-E, no probes) with
// the decisions taken from stepEffectDecls when useDecls is set, and from the bare
// model when it is not (what the driver did before KFZ-2026-198 and 208). It
// supports role.grant and role.revoke only.
func runDeclaredSteps(tb testing.TB, steps []seqStep, f *seqFault, useDecls bool) []string {
	tb.Helper()
	w := newSeqWorld(tb)
	defer w.close()
	admin := w.fx.principals[pkGlobalAdmin]
	var out []string
	for i, st := range steps {
		if st.Kind != skGrant && st.Kind != skRevoke {
			tb.Fatalf("prototype driver: step %d kind %s is not modelled", i, seqKindNames[st.Kind])
		}
		call := buildCall(tb, w.fx, st)
		p := w.fx.principals[st.Actor]
		coreDB := w.legs[layerCore].db
		before := map[layer]string{}
		for _, l := range seqLayers {
			before[l] = authzSnapshot(w.legs[l].db)
		}
		var decl *stepEffectDecl
		if useDecls {
			decl = declFor(st, call, coreDB)
		}
		modelWant := Denied
		if (model{coreDB}).allowed(dynPrincipal(coreDB, p), *call.req) {
			modelWant = Allowed
		}
		outs := map[layer]*legOutcome{}
		for _, l := range seqLayers {
			o := execMutator(tb, w.legs[l], l, call, w.p(l, st.Actor))
			if f != nil && f.step != nil && o.NA == "" {
				o = f.step(l, st, w.legs[l], o)
			}
			outs[l] = o
		}
		tag := fmt.Sprintf("step %d %s", i, st)
		var allow, deny []string
		consensus := Other
		for _, l := range seqLayers {
			switch {
			case outs[l].NA != "":
			case outs[l].Outcome == Allowed:
				allow = append(allow, string(l))
			case outs[l].Outcome == Denied:
				deny = append(deny, string(l))
			}
		}
		switch {
		case decl != nil:
			for _, l := range seqLayers {
				o := outs[l]
				if o.NA != "" {
					continue
				}
				ok := false
				switch decl.answer {
				case answerNotFound:
					ok = o.Outcome == Denied
				case answerClientFail:
					ok = o.Outcome == Other && (l == layerCore || isClientError(l, o))
				}
				if !ok {
					out = append(out, fmt.Sprintf("O-S:declared-answer(%s;decl=%s;want=%s;%s answered %s %q)", tag, decl.id, decl.answer, l, o.Outcome, o.Detail))
				}
				if authzSnapshot(w.legs[l].db) != before[l] {
					out = append(out, fmt.Sprintf("O-E:declared-refusal-changed-state(%s;decl=%s;%s)", tag, decl.id, l))
				}
			}
		case len(allow) > 0 && len(deny) > 0:
			out = append(out, fmt.Sprintf("O-S:layers-disagree(%s;allow=%s;deny=%s)", tag, strings.Join(allow, "+"), strings.Join(deny, "+")))
		default:
			switch {
			case len(allow) > 0:
				consensus = Allowed
			case len(deny) > 0:
				consensus = Denied
			}
			if consensus != Other && consensus != modelWant {
				out = append(out, fmt.Sprintf("O-S:step-vs-model(%s;got=%s;model=%s)", tag, consensus, modelWant))
			}
			if consensus == Denied {
				for _, l := range seqLayers {
					if authzSnapshot(w.legs[l].db) != before[l] {
						out = append(out, fmt.Sprintf("O-E:denied-step-changed-state(%s;%s)", tag, l))
					}
				}
			}
			if consensus == Allowed {
				for _, l := range seqLayers {
					if outs[l].NA != "" {
						_ = call.core(actorCtx(context.Background(), admin), w.legs[l], admin)
					}
				}
			}
		}
	}
	return out
}

func hasClass(fs []string, prefix string) bool {
	for _, f := range fs {
		if strings.HasPrefix(f, prefix) {
			return true
		}
	}
	return false
}

// The two sequences of the false-positive records.
var (
	// KFZ-2026-208: a project admin revokes the viewer's grant at A, then the global
	// admin revokes the same grant. The second one is not-found on every transport.
	seqSecondRevoke = []seqStep{
		{skRevoke, pkProjAdmin, pkViewer, tA, 0, 0},
		{skRevoke, pkGlobalAdmin, pkViewer, tA, 0, 0},
	}
	// KFZ-2026-198: the legacy role (grantRoles[3], editor) granted at a project.
	seqLegacyAtProject = []seqStep{{skGrant, pkGlobalAdmin, pkNone, tA, 3, 0}}
)

// Green: the two false positives pass under the declarations, and each is red
// without them (the declaration is what makes it pass).
func TestSeqEffectDecl_FalsePositivesPassOnlyWithTheDeclaration(t *testing.T) {
	t.Run("208 second revoke", func(t *testing.T) {
		if fs := runDeclaredSteps(t, seqSecondRevoke, nil, true); len(fs) > 0 {
			t.Fatalf("declared table: findings on the second revoke of an absent grant: %v", fs)
		}
		if fs := runDeclaredSteps(t, seqSecondRevoke, nil, false); !hasClass(fs, "O-S:step-vs-model") {
			t.Fatalf("without the declaration the bare model must reproduce KFZ-2026-208 (step-vs-model), got %v", fs)
		}
	})
	t.Run("198 legacy role at a project", func(t *testing.T) {
		if fs := runDeclaredSteps(t, seqLegacyAtProject, nil, true); len(fs) > 0 {
			t.Fatalf("declared table: findings on a legacy role at a project: %v", fs)
		}
		// Not red without the declaration: the step logic treats an all-400 consensus
		// as "no verdict", so 198's false positive lived in the model/probe path, not
		// here. What the declaration adds for 198 is the planted accept below, which
		// the inline skip in runSeq cannot see.
		if fs := runDeclaredSteps(t, seqLegacyAtProject, nil, false); len(fs) != 0 {
			t.Fatalf("bare step logic unexpectedly reports on an all-400 consensus: %v", fs)
		}
	})
}

// Red: planted real defects the declarations must not hide.
func TestSeqEffectDecl_PlantedDefectsStillFail(t *testing.T) {
	allLegs := func(n int, o *legOutcome) *seqFault {
		calls := map[layer]int{}
		return &seqFault{name: "planted-answer", step: func(l layer, _ seqStep, _ *leg, got *legOutcome) *legOutcome {
			calls[l]++
			if calls[l] == n {
				return o
			}
			return got
		}}
	}
	t.Run("a transport that succeeds on a revoke of an absent grant", func(t *testing.T) {
		fs := runDeclaredSteps(t, seqSecondRevoke, allLegs(2, &legOutcome{Outcome: Allowed, Detail: "planted-ok"}), true)
		if !hasClass(fs, "O-S:declared-answer") {
			t.Fatalf("a success for a revoke of an absent grant must fail, got %v", fs)
		}
	})
	t.Run("a refusal that still writes (partial commit behind the not-found)", func(t *testing.T) {
		calls := map[layer]int{}
		f := &seqFault{name: "refusal-regrants", step: func(l layer, st seqStep, lg *leg, o *legOutcome) *legOutcome {
			calls[l]++
			if calls[l] == 2 {
				// the second revoke answers like the product (not-found) but leaves a grant behind
				viewer := lg.fx.principals[pkViewer]
				_, rid := grantRole(lg.fx, st.Role)
				if err := lg.c.AssignUserRole(actorCtx(context.Background(), lg.fx.principals[pkGlobalAdmin]), lg.fx.principals[pkGlobalAdmin].userID, viewer.userID, rid, core.Scope{ProjectID: pid(lg.fx, st.T)}, false); err != nil {
					t.Fatalf("plant: %v", err)
				}
			}
			return o
		}}
		fs := runDeclaredSteps(t, seqSecondRevoke, f, true)
		if !hasClass(fs, "O-E:declared-refusal-changed-state") {
			t.Fatalf("a not-found answer that changed the grant tables must fail, got %v", fs)
		}
	})
	t.Run("a revoke of a HELD grant refused as not-found is not absorbed", func(t *testing.T) {
		steps := []seqStep{{skGrant, pkGlobalAdmin, pkNone, tA, 0, 0}, {skRevoke, pkGlobalAdmin, pkNone, tA, 0, 0}}
		denied := &legOutcome{Outcome: Denied, Detail: "planted-not-found"}
		fs := runDeclaredSteps(t, steps, allLegs(2, denied), true)
		if !hasClass(fs, "O-S:step-vs-model") {
			t.Fatalf("a held grant's revoke answered not-found must stay step-vs-model, got %v", fs)
		}
	})
	t.Run("a transport that ACCEPTS a legacy role at a project", func(t *testing.T) {
		fs := runDeclaredSteps(t, seqLegacyAtProject, allLegs(1, &legOutcome{Outcome: Allowed, Detail: "planted-ok"}), true)
		if !hasClass(fs, "O-S:declared-answer") {
			t.Fatalf("an accepted legacy role at a project must fail, got %v", fs)
		}
		// The inline `continue` in runSeq never runs the step, so the same plant is invisible to it.
		legacy := runSeq(t, seqLegacyAtProject, allLegs(1, &legOutcome{Outcome: Allowed, Detail: "planted-ok"}), nil)
		t.Logf("runSeq (inline skip) on the same plant: %d finding(s) %v", len(legacy), legacy)
	})
}
