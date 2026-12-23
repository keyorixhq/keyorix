package mealy

import (
	"strings"
	"testing"
)

// Each property kind is shown to find a planted violation, with the shortest
// replay, on a small hand-made machine, and to hold on the same machine
// without the plant. Outputs are "<status>/<label>"; a state "user.2" has
// label "user", and a transition the spec does not list is refused and keeps
// the state.

var propInputs = []string{"login", "elevate", "sudo", "logout", "refresh"}

const propLabel = "/([^/]*)$"

func propMachine(t *testing.T, lines ...string) *Machine {
	t.Helper()
	m := spec(t, propInputs, "", lines...)
	for s := range m.NumStates() {
		for a := range m.Inputs {
			if m.Source[s][a] == "" {
				label, _, _ := strings.Cut(m.Names[s], ".")
				m.Out[s][a] = "4xx/" + label
			}
		}
	}
	return m
}

// cleanProp: anon logs in as user; elevate makes admin; logout from either
// ends in anon; sudo is refused.
var cleanProp = []string{
	"anon login -> user 2xx/user",
	"user elevate -> admin 2xx/admin",
	"user logout -> anon 2xx/anon",
	"admin logout -> anon 2xx/anon",
	"admin refresh -> admin 2xx/admin",
	"user refresh -> user 2xx/user",
}

func plant(lines ...string) []string {
	return append(append([]string(nil), cleanProp...), lines...)
}

func check(t *testing.T, m *Machine, p Property) PropertyResult {
	t.Helper()
	if p.ID == "" {
		p.ID = "t"
	}
	v, err := CheckProperty(m, propLabel, p)
	if err != nil {
		t.Fatalf("CheckProperty: %v", err)
	}
	return v
}

func wantViolation(t *testing.T, v PropertyResult, replay string) {
	t.Helper()
	if v.Holds {
		t.Fatal("planted violation not found")
	}
	if got := Words(propInputs, v.Replay); got != replay {
		t.Fatalf("replay %q, want the shortest %q (%s)", got, replay, v.Detail)
	}
	if len(v.Outputs) != len(v.Replay) {
		t.Fatalf("outputs %v do not follow the replay", v.Outputs)
	}
}

func TestSafetyFindsShortestPlantedViolation(t *testing.T) {
	p := Property{Kind: KindSafety, From: []string{"label ^user$"}, Forbid: "/admin$", Unless: []string{"^elevate 2xx"}}
	if v := check(t, propMachine(t, cleanProp...), p); !v.Holds {
		t.Fatalf("clean machine: %s %s", Words(propInputs, v.Replay), v.Detail)
	}
	// sudo reaches admin without elevate; so does refresh after a detour, but
	// that replay is longer.
	m := propMachine(t, plant("user sudo -> admin 2xx/admin", "anon refresh -> anon.stale 2xx/anon", "anon.stale refresh -> admin 2xx/admin")...)
	wantViolation(t, check(t, m, p), "login sudo")
}

func TestSafetyUnlessReleasesOnlyThroughTheNamedInput(t *testing.T) {
	// Logout arms the monitor (the initial state is a logout target too, so it
	// starts armed); after an admin's logout, refresh revives the session.
	p := Property{Kind: KindSafety, From: []string{"after ^logout 2xx"}, Forbid: "/(user|admin)$", Unless: []string{"^login 2xx"}}
	if v := check(t, propMachine(t, cleanProp...), p); !v.Holds {
		t.Fatalf("clean machine: %s", v.Detail)
	}
	m := propMachine(t, plant("admin logout -> anon.out 2xx/anon", "anon.out login -> user 2xx/user", "anon.out refresh -> user 2xx/user")...)
	wantViolation(t, check(t, m, p), "login elevate logout refresh")
	// Released by login: the same revival after a fresh login is allowed.
	m = propMachine(t, plant("admin logout -> anon.out 2xx/anon", "anon.out login -> user.in 2xx/user", "user.in refresh -> user 2xx/user",
		"user.in logout -> anon 2xx/anon", "user.in elevate -> admin 2xx/admin")...)
	if v := check(t, m, p); !v.Holds {
		t.Fatalf("released by login: %s %s", Words(propInputs, v.Replay), v.Detail)
	}
}

func TestEquivalentEffectFindsLeftover(t *testing.T) {
	p := Property{Kind: KindEquivalent, A: []string{"word login"}, B: []string{"word login elevate logout login"}}
	if v := check(t, propMachine(t, cleanProp...), p); !v.Holds {
		t.Fatalf("clean machine: %s", v.Detail)
	}
	// After the cycle the user can sudo: a leftover of the elevation.
	m := propMachine(t, plant(
		"admin logout -> anon.2 2xx/anon",
		"anon.2 login -> user.2 2xx/user",
		"user.2 sudo -> admin 2xx/admin",
		"user.2 logout -> anon.2 2xx/anon",
		"user.2 elevate -> admin 2xx/admin",
		"user.2 refresh -> user.2 2xx/user",
	)...)
	v := check(t, m, p)
	wantViolation(t, v, "login sudo")
	if got := Words(propInputs, v.Other); got != "login elevate logout login sudo" {
		t.Fatalf("other replay %q", got)
	}
	// Leaving sudo out of the compared words hides the leftover.
	p.Except = []string{"sudo"}
	if v := check(t, m, p); !v.Holds {
		t.Fatalf("with sudo excepted: %s", v.Detail)
	}
}

func TestResetFindsStickyState(t *testing.T) {
	p := Property{Kind: KindReset, From: []string{"all"}, Target: []string{"label ^anon$"}, Bound: 1}
	if v := check(t, propMachine(t, cleanProp...), p); !v.Holds {
		t.Fatalf("clean machine: %s", v.Detail)
	}
	// sudo leads to a root state logout cannot leave.
	m := propMachine(t, plant("user sudo -> root 2xx/root", "root logout -> root 2xx/root")...)
	v := check(t, m, p)
	wantViolation(t, v, "login sudo")
	if !strings.Contains(v.Detail, "no input sequence returns") {
		t.Fatalf("detail %q", v.Detail)
	}
	// A state two inputs away breaks bound 1 but not bound 2.
	m = propMachine(t, plant("user sudo -> root 2xx/root", "root logout -> user 2xx/user")...)
	wantViolation(t, check(t, m, p), "login sudo")
	p.Bound = 2
	if v := check(t, m, p); !v.Holds {
		t.Fatalf("bound 2: %s", v.Detail)
	}
}

func TestMonotoneFindsRaiseOutsideAllowList(t *testing.T) {
	p := Property{Kind: KindMonotone, Allow: []string{"login", "elevate"}, Levels: []Level{
		{Name: "anon", Label: "^anon$"}, {Name: "user", Label: "^user$"}, {Name: "admin", Label: "^admin$"},
	}}
	if v := check(t, propMachine(t, cleanProp...), p); !v.Holds {
		t.Fatalf("clean machine: %s", v.Detail)
	}
	m := propMachine(t, plant("user refresh -> admin 2xx/admin")...)
	v := check(t, m, p)
	wantViolation(t, v, "login refresh")
	if v.Detail != "refresh raises user to admin" {
		t.Fatalf("detail %q", v.Detail)
	}
}

func TestPropertyRefusedWhenUndecidable(t *testing.T) {
	m := propMachine(t, cleanProp...)
	for name, p := range map[string]Property{
		"vacuous selector":  {Kind: KindSafety, From: []string{"label ^nobody$"}, Forbid: "x"},
		"empty selector":    {Kind: KindSafety, Forbid: "x"},
		"unknown term":      {Kind: KindSafety, From: []string{"near x"}, Forbid: "x"},
		"unknown symbol":    {Kind: KindEquivalent, A: []string{"init"}, B: []string{"init"}, Except: []string{"jump"}},
		"unlevelled state":  {Kind: KindMonotone, Levels: []Level{{Name: "anon", Label: "^anon$"}}},
		"no bound":          {Kind: KindReset, From: []string{"all"}, Target: []string{"init"}},
		"unknown kind":      {Kind: "liveness"},
		"safety, no forbid": {Kind: KindSafety, From: []string{"all"}},
	} {
		p.ID = name
		if _, err := CheckProperty(m, propLabel, p); err == nil {
			t.Errorf("%s: decided, want an error", name)
		}
	}
	// A label pattern that does not make the label a function of the state.
	if _, err := CheckProperty(m, "^(\\d)", Property{ID: "x", Kind: KindReset, From: []string{"all"}, Target: []string{"init"}, Bound: 1}); err == nil {
		t.Error("label that differs per incoming transition: decided, want an error")
	}
}

func TestParsePropertyFileNeedsCitation(t *testing.T) {
	good := `{"format":1,"label":"x","properties":[{"id":"a","kind":"reset","says":"s","cite":"ADR-1"}]}`
	if _, err := ParsePropertyFile([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"format":1,"label":"x","properties":[{"id":"a","kind":"reset","says":"s"}]}`,
		`{"format":1,"label":"x","properties":[{"id":"a","kind":"reset","says":"s","cite":"c"},{"id":"a","kind":"reset","says":"s","cite":"c"}]}`,
		`{"format":2,"label":"x","properties":[]}`,
		`{"format":1,"label":"x","properties":[{"id":"a","kind":"reset","says":"s","cite":"c","frm":["all"]}]}`,
	} {
		if _, err := ParsePropertyFile([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestConfirmTransitionsCatchesSecondAnswer(t *testing.T) {
	m := propMachine(t, cleanProp...)
	if w, _, _, err := ConfirmTransitions(m, MachineSUL(m), 2); err != nil || w != nil {
		t.Fatalf("deterministic system: word %v err %v", w, err)
	}
	calls := 0
	flaky := SULFunc(func(w []int) ([]string, error) {
		outs, _ := m.Run(w)
		if len(w) == 2 && w[0] == 0 && w[1] == 1 { // login elevate
			calls++
			if calls == 2 {
				outs[1] = "4xx/user"
			}
		}
		return outs, nil
	})
	w, want, got, err := ConfirmTransitions(m, flaky, 2)
	if err != nil || Words(propInputs, w) != "login elevate" || want[1] == got[1] {
		t.Fatalf("second answer not caught: word %q want %v got %v err %v", Words(propInputs, w), want, got, err)
	}
}
