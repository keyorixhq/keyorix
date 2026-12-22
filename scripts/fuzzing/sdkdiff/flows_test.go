package sdkdiff

import (
	"strings"
	"testing"
)

// A flow that never reaches its goal compares nothing: a rejected grant leaves
// the state and audit of every leg equal because nothing happened. For each flow
// with a valid pool entry, every step must succeed and the goal must show in the
// final state.
func TestFlowsActuallySucceed(t *testing.T) {
	spec := loadSpec(t)
	raw, _ := allLegs(t)
	cases := []struct {
		name  string
		p     Params
		state []string // substrings the final state must carry
	}{
		{"secret-lifecycle", Params{Flow: 0, Updates: 1}, []string{`"Name":"alpha-1"`, `"Versions":2`}},
		{"token-lifecycle", Params{Flow: 1}, []string{`"pats":[{`}},
		{"membership viewer", Params{Flow: 2, Role: 0}, []string{`"member_roles":["project_viewer"`}},
		{"membership admin", Params{Flow: 2, Role: 1}, []string{`"member_roles":["project_admin"`}},
	}
	for _, c := range cases {
		seq, err := Generate(spec, c.p)
		if err != nil {
			t.Fatal(err)
		}
		obs := runSequence(t, spec, seq, raw)
		for i, st := range obs.Steps {
			if st.Class != "ok" {
				t.Errorf("%s: step %d %s returned %s (%d), want a successful step", c.name, i, st.Op, st.Class, st.Status)
			}
		}
		for _, want := range c.state {
			if !strings.Contains(obs.State, want) {
				t.Errorf("%s: final state lacks %s: %s", c.name, want, obs.State)
			}
		}
	}
	// the refused pool entries stay refused, so the refusal path is covered too
	for role := 2; role < len(RolePool); role++ {
		seq, err := Generate(spec, Params{Flow: 2, Role: role})
		if err != nil {
			t.Fatal(err)
		}
		if st := runSequence(t, spec, seq, raw).Steps[0]; st.Class != "validation" {
			t.Errorf("role %q: addProjectMember returned %s (%d), want validation", RolePool[role], st.Class, st.Status)
		}
	}
}
