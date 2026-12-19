package rules

import (
	"encoding/json"
	"math/rand"
	"os"
	"slices"
	"strings"
	"testing"
)

// Replays the solver witnesses of docs/formal/smt-decisions (SMT-DECISION-1) against
// the real functions. The witnesses and their expected verdicts come from the
// independent specification SPEC.md, not from this package; regenerate them with
// scripts/fuzz/smt-witnesses.sh (needs z3). A witness whose expect is null touches an
// open SPEC question: its Go verdict is logged, not judged.

const smtWitnessFile = "../../../docs/formal/smt-decisions/witnesses.json"

type smtRestriction struct {
	Permissions []string `json:"permissions"`
	Project     uint     `json:"project"`
	Environment uint     `json:"environment"`
	Corrupted   bool     `json:"corrupted"`
	Column      string   `json:"column"`
}

func (r smtRestriction) toRule() *PATRestriction {
	if r.Corrupted {
		return &PATRestriction{Permissions: DecodePATScopes(r.Column)} // D2 then D4
	}
	return &PATRestriction{Permissions: r.Permissions, ProjectID: r.Project, EnvironmentID: r.Environment}
}

type smtWitnesses struct {
	Sentinel string `json:"sentinel"`
	PAT      []struct {
		ID          string         `json:"id"`
		Rule        string         `json:"rule"`
		Question    string         `json:"question"`
		Restriction smtRestriction `json:"restriction"`
		Permission  string         `json:"permission"`
		Project     uint           `json:"project"`
		Environment uint           `json:"environment"`
		Expect      *bool          `json:"expect"`
	} `json:"pat"`
	Decode []struct {
		ID       string          `json:"id"`
		Rule     string          `json:"rule"`
		Question string          `json:"question"`
		Column   string          `json:"column"`
		Expect   json.RawMessage `json:"expect"`
	} `json:"decode"`
	Normalize []struct {
		ID     string  `json:"id"`
		Rule   string  `json:"rule"`
		Entry  string  `json:"entry"`
		Expect *string `json:"expect"`
	} `json:"normalize"`
}

func loadSMTWitnesses(t *testing.T) smtWitnesses {
	t.Helper()
	raw, err := os.ReadFile(smtWitnessFile)
	if err != nil {
		t.Fatalf("read witnesses: %v", err)
	}
	var w smtWitnesses
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatalf("parse witnesses: %v", err)
	}
	if len(w.PAT) == 0 || len(w.Decode) == 0 || len(w.Normalize) == 0 {
		t.Fatalf("witness file has an empty section")
	}
	return w
}

func TestSMTWitnessReplay_PATAllows(t *testing.T) {
	w := loadSMTWitnesses(t)
	if w.Sentinel != PATScopeCorrupted[0] {
		t.Fatalf("witness sentinel %q, code sentinel %q: regenerate the witnesses", w.Sentinel, PATScopeCorrupted[0])
	}
	for _, c := range w.PAT {
		got := c.Restriction.toRule().Allows(c.Permission, Scope{ProjectID: c.Project, EnvironmentID: c.Environment})
		if c.Expect == nil {
			t.Logf("%s %s (open): %+v %q {%d,%d} -> %v", c.ID, c.Question, c.Restriction, c.Permission, c.Project, c.Environment, got)
			continue
		}
		if got != *c.Expect {
			t.Errorf("%s rule %s: %+v Allows(%q, {%d,%d}) = %v, SPEC says %v",
				c.ID, c.Rule, c.Restriction, c.Permission, c.Project, c.Environment, got, *c.Expect)
		}
	}
}

func TestSMTWitnessReplay_DecodePATScopes(t *testing.T) {
	for _, c := range loadSMTWitnesses(t).Decode {
		got := DecodePATScopes(c.Column)
		var want []string
		switch string(c.Expect) {
		case "null":
			t.Logf("%s %s (open): %q -> %q", c.ID, c.Question, c.Column, got)
			continue
		case `"unrestricted"`:
			want = nil
		case `"corrupted"`:
			want = PATScopeCorrupted
		default:
			if err := json.Unmarshal(c.Expect, &want); err != nil {
				t.Fatalf("%s: expect %s: %v", c.ID, c.Expect, err)
			}
		}
		if !slices.Equal(got, want) || (want == nil) != (got == nil) {
			t.Errorf("%s rule %s: DecodePATScopes(%q) = %q, SPEC says %q", c.ID, c.Rule, c.Column, got, want)
		}
	}
}

func TestSMTWitnessReplay_NormalizeIPv4MappedCIDR(t *testing.T) {
	for _, c := range loadSMTWitnesses(t).Normalize {
		got, err := NormalizeIPv4MappedCIDR(c.Entry)
		switch {
		case c.Expect == nil && err == nil:
			t.Errorf("%s rule %s: NormalizeIPv4MappedCIDR(%q) = %q, SPEC says refused", c.ID, c.Rule, c.Entry, got)
		case c.Expect != nil && (err != nil || got != *c.Expect):
			t.Errorf("%s rule %s: NormalizeIPv4MappedCIDR(%q) = %q, %v; SPEC says %q", c.ID, c.Rule, c.Entry, got, err, *c.Expect)
		}
	}
}

// specAllows is SPEC.md section A (A1-A7, D4) written out by hand. ok is false when
// the request touches an open question (Q1, Q2, Q3).
func specAllows(r *PATRestriction, perm string, s Scope) (allowed, ok bool) {
	if slices.Equal(r.Permissions, PATScopeCorrupted) {
		return false, perm != PATScopeCorrupted[0] // D4; Q3
	}
	if (r.ProjectID != 0 && s.ProjectID != r.ProjectID) || (r.EnvironmentID != 0 && s.EnvironmentID != r.EnvironmentID) {
		return false, true // A5, A6, A7
	}
	if len(r.Permissions) == 0 {
		return true, true // A1
	}
	open := false
	for _, e := range r.Permissions {
		stem, isPrefix := strings.CutSuffix(e, ".*")
		switch {
		case e == "*" || e == perm: // A3
			return true, true
		case isPrefix && stem != "" && !strings.Contains(stem, "*"): // A4
			if perm == stem || perm == stem+"." {
				open = true // Q1
			} else if strings.HasPrefix(perm, stem+".") {
				return true, true
			}
		case strings.Contains(e, "*"):
			open = true // Q2
		}
	}
	return false, !open // A2
}

// TestSMTDecisionDifferential_PATAllows compares Allows with the hand-written SPEC
// reference on seeded-random restrictions and requests. No solver.
func TestSMTDecisionDifferential_PATAllows(t *testing.T) {
	rng := rand.New(rand.NewSource(20261219)) //nolint:gosec // reproducible test input
	atoms := []string{"secrets", "audit", "s", "read", "write", "*", "", "x"}
	word := func() string {
		parts := make([]string, 1+rng.Intn(3))
		for i := range parts {
			parts[i] = atoms[rng.Intn(len(atoms))]
		}
		return strings.Join(parts, ".")
	}
	small := func() uint { return uint(rng.Intn(4)) }
	cases, open := 0, 0
	for range 20000 {
		r := &PATRestriction{ProjectID: small(), EnvironmentID: small()}
		if rng.Intn(10) == 0 {
			r = &PATRestriction{Permissions: PATScopeCorrupted, ProjectID: r.ProjectID}
		} else {
			for range rng.Intn(4) {
				r.Permissions = append(r.Permissions, word())
			}
		}
		perm, s := word(), Scope{ProjectID: small(), EnvironmentID: small()}
		want, ok := specAllows(r, perm, s)
		if !ok {
			open++
			continue
		}
		cases++
		if got := r.Allows(perm, s); got != want {
			t.Errorf("%+v Allows(%q, %+v) = %v, SPEC says %v", r, perm, s, got, want)
		}
	}
	if cases < 10000 {
		t.Fatalf("only %d judged cases (%d open): the generator drifted", cases, open)
	}
	t.Logf("%d judged cases, %d on open questions", cases, open)
}
