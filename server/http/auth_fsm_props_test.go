package http

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
)

// AUTHFSM-PROPS-1: temporal properties of the learned auth machine, decided by
// graph search on the committed snapshot (no learning in CI). The reviewed
// property list, each with its citation, is testdata/auth_fsm_properties.json;
// docs/fuzzing/auth-fsm-properties.md states what a verdict does and does not
// mean.
const authFSMPropertiesPath = "testdata/auth_fsm_properties.json"

// authFSMAccountStatesMachine turns the same-class-same-effect harness into a
// machine the property layer can read: one state per account state, a
// "set-<state>" input per state, and one input per credential and probe
// ("own:list-tokens") whose output is the decision taken in that state. Every
// output has the empty label: properties select states by the set- input that
// entered them ("after ^set-suspended "), so two states compare by their
// decisions alone. The
// account states are set in storage, outside the learned alphabet, so this is
// how properties about suspended and deprovisioned accounts are checked.
func authFSMAccountStatesMachine(t *testing.T) *mealy.Machine {
	t.Helper()
	tpl, t0 := fsmSetup(t)
	var states []string
	for _, cls := range authFSMClasses {
		states = append(states, cls.members...)
	}
	m := &mealy.Machine{Names: states}
	for _, s := range states {
		m.Inputs = append(m.Inputs, "set-"+s)
	}
	for _, d := range authFSMDerivedOrder {
		for _, p := range authFSMClassProbes {
			m.Inputs = append(m.Inputs, d+":"+p)
		}
	}
	for i, state := range states {
		next := make([]int, len(m.Inputs))
		out := make([]string, len(m.Inputs))
		for j := range states {
			next[j], out[j] = j, "-/"
		}
		a := len(states)
		for _, d := range authFSMDerivedOrder {
			cl := newFSMClient(t, tpl, t0)
			dec := authFSMClassDecide(t, tpl, cl, d, state)
			cl.closeDB()
			for _, p := range authFSMClassProbes {
				next[a], out[a] = i, dec[p]+"/"
				a++
			}
		}
		m.Next = append(m.Next, next)
		m.Out = append(m.Out, out)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestAuthFSM_Properties decides every property of the reviewed list. A
// property marked known_open must still be violated (it names the issue that
// tracks it) and fails once it holds, so the mark is removed with the fix.
// KEYORIX_AUTH_FSM_PROPS_SNAPSHOT checks another snapshot file instead of the
// baseline (for example one learned on an older commit).
func TestAuthFSM_Properties(t *testing.T) {
	raw, err := os.ReadFile(authFSMPropertiesPath)
	if err != nil {
		t.Fatal(err)
	}
	pf, err := mealy.ParsePropertyFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	snap := readAuthFSMBaseline(t)
	if path := os.Getenv("KEYORIX_AUTH_FSM_PROPS_SNAPSHOT"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if snap, err = mealy.ParseSnapshot(b); err != nil {
			t.Fatal(err)
		}
	}
	learned, err := snap.Machine()
	if err != nil {
		t.Fatal(err)
	}
	machines := map[string]*mealy.Machine{"learned": learned}
	var table strings.Builder
	fmt.Fprintf(&table, "snapshot %.12s (commit %s, %d states)\n", snap.Hash, snap.Commit, learned.NumStates())
	for _, p := range pf.Properties {
		name := p.Machine
		if name == "" {
			name = "learned"
		}
		if name == "account-states" && machines[name] == nil {
			machines[name] = authFSMAccountStatesMachine(t)
		}
		m := machines[name]
		if m == nil {
			t.Errorf("%s: unknown machine %q", p.ID, name)
			continue
		}
		v, err := mealy.CheckProperty(m, pf.Label, p)
		if err != nil {
			t.Errorf("%s: cannot be decided as written: %v", p.ID, err)
			continue
		}
		verdict := "holds"
		if !v.Holds {
			verdict = "VIOLATED"
		}
		fmt.Fprintf(&table, "%-42s %-20s %s\n", p.ID, p.Kind, verdict)
		if v.Holds {
			if p.KnownOpen != "" {
				t.Errorf("%s holds now: remove known_open %s and close the issue if the fix is merged", p.ID, p.KnownOpen)
			}
			continue
		}
		ce := fmt.Sprintf("%s\n  replay: %s\n  outputs: %s", v.Detail, mealy.Words(m.Inputs, v.Replay), strings.Join(v.Outputs, " "))
		if v.Other != nil {
			ce += fmt.Sprintf("\n  versus: %s\n  outputs: %s", mealy.Words(m.Inputs, v.Other), strings.Join(v.OtherOutputs, " "))
		}
		fmt.Fprintf(&table, "  %s\n", strings.ReplaceAll(ce, "\n", "\n  "))
		if p.KnownOpen == "" {
			t.Errorf("%s (%s): %s\n%s", p.ID, p.Kind, p.Says, ce)
		}
	}
	t.Logf("properties (replay a learned word with KEYORIX_AUTH_FSM_REPLAY, see auth-fsm-learn.md):\n%s", table.String())
}

// TestAuthFSM_BaselineAnswersTwice replays every transition of the committed
// baseline twice on fresh servers and fails on the first answer that differs
// from the baseline or from the previous execution. The learner's cache
// re-observes shared prefixes and rechecks every 200th query whole; this
// covers every transition a property verdict uses. On demand
// (KEYORIX_AUTH_FSM_LEARN=1): about 3,500 queries.
func TestAuthFSM_BaselineAnswersTwice(t *testing.T) {
	if os.Getenv("KEYORIX_AUTH_FSM_LEARN") != "1" {
		t.Skip("KEYORIX_AUTH_FSM_LEARN=1 not set: replaying every transition takes about a minute (docs/fuzzing/auth-fsm-properties.md)")
	}
	quietLogs(t)
	m, err := readAuthFSMBaseline(t).Machine()
	if err != nil {
		t.Fatal(err)
	}
	tpl, t0 := fsmSetup(t)
	w, want, got, err := mealy.ConfirmTransitions(m, authFSMSUL(t, tpl, t0), 2)
	switch {
	case err != nil:
		t.Fatalf("%s: %v", mealy.Words(m.Inputs, w), err)
	case w != nil:
		t.Fatalf("answer differs from the baseline or the previous execution\n  replay: %s\n  baseline: %s\n  now:      %s",
			mealy.Words(m.Inputs, w), strings.Join(want, " "), strings.Join(got, " "))
	}
}
