package main

// CI-MG-NARROW-1: the adr-numbers ledger steps and static-analysis's gosec
// read the answer of a `narrow` step (scripts/ci/mg-narrow.py, whose
// own decisions are pinned by scripts/ci/mg_narrow_test.go). These checks pin
// the wiring in ci.yml: the narrow step always runs before its consumers, a
// "skip" turns off exactly the two steps of its own ledger and nothing else,
// any other answer (filter, run, or none at all) leaves the existing
// conditions exactly as they were, and the closure steps take the filtered
// ledger through CLOSURE_LEDGER. govulncheck reads no narrow answer at all and
// runs on every event (CI-MG-NARROW-FIX-1).

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

type narrowStep struct {
	ID   string            `yaml:"id"`
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
}

func loadNarrowJobs(t *testing.T) map[string][]narrowStep {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []narrowStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatalf("ci.yml: %v", err)
	}
	out := map[string][]narrowStep{}
	for name, j := range wf.Jobs {
		out[name] = j.Steps
	}
	return out
}

func TestMGNarrowStepRunsFirstAndUnconditionally(t *testing.T) {
	jobs := loadNarrowJobs(t)
	consumers := map[string][]string{
		"adr-numbers":     {"./scripts/check-closures.sh --self-test", "./scripts/check-closures.sh", "./scripts/check-adr-conformance.sh --self-test", "./scripts/check-adr-conformance.sh"},
		"static-analysis": {"gosec -severity medium"},
	}
	mode := map[string]string{"adr-numbers": "adr", "static-analysis": "static"}
	for job, runs := range consumers {
		narrowAt := -1
		for i, s := range jobs[job] {
			if s.ID == "narrow" {
				narrowAt = i
				if strings.TrimSpace(s.If) != "" {
					t.Errorf("%s narrow step has if %q: it must always run (a skipped narrow step answers nothing, which its consumers read as run, but it also hides the decision)", job, s.If)
				}
				if want := "python3 scripts/ci/mg-narrow.py " + mode[job]; strings.TrimSpace(s.Run) != want {
					t.Errorf("%s narrow step runs %q, want %q", job, s.Run, want)
				}
				for _, k := range []string{"EVENT_NAME", "REPO", "MG_BASE_SHA", "MG_HEAD_SHA", "GH_TOKEN"} {
					if s.Env[k] == "" {
						t.Errorf("%s narrow step lacks env %s", job, k)
					}
				}
			}
		}
		if narrowAt < 0 {
			t.Fatalf("ci.yml job %s has no step with id narrow", job)
		}
		for _, want := range runs {
			found := false
			for i, s := range jobs[job] {
				if strings.Contains(s.Run, want) {
					found = true
					if i < narrowAt {
						t.Errorf("%s step %q runs before the narrow step it reads", job, s.Name)
					}
				}
			}
			if !found {
				t.Errorf("ci.yml job %s has no step running %q", job, want)
			}
		}
	}
	for _, s := range jobs["adr-numbers"] {
		r := strings.TrimSpace(s.Run)
		if r == "./scripts/check-closures.sh" || r == "./scripts/check-closures.sh --self-test" {
			if got := s.Env["CLOSURE_LEDGER"]; got != "${{ steps.narrow.outputs.closures_ledger }}" {
				t.Errorf("adr-numbers step %q: env CLOSURE_LEDGER = %q, want the narrow step's closures_ledger", s.Name, got)
			}
		}
	}
	// Narrowing in static-analysis is inside the step (exit 0), never a
	// step-level skip of gosec.
	for _, s := range jobs["static-analysis"] {
		if s.Name == "gosec" && strings.Contains(s.If, "steps.narrow") {
			t.Errorf("static-analysis step %q is skipped through its if: narrowing there must log and exit 0", s.Name)
		}
	}
}

// CI-MG-NARROW-FIX-1: govulncheck must run on every event, merge_group
// included. A new advisory fails an unchanged tree (CI-REPLAY-1: 6 merge_group
// runs really failed on GO-2026-7037 and others on 2026-12-11 that the
// narrowed step would have skipped, 3 of them going green), so no input of
// the narrow step may turn it off: every step that runs check-govulncheck.sh
// has no condition other than the job's own (or not-cancelled), reads no
// narrow output, and has no early exit.
func TestMGNarrowNeverGatesGovulncheck(t *testing.T) {
	found := 0
	for _, s := range loadNarrowJobs(t)["static-analysis"] {
		if !strings.Contains(s.Run, "scripts/ci/check-govulncheck.sh") {
			continue
		}
		found++
		if cond := strings.TrimSpace(s.If); cond != "" && cond != "success() || failure()" {
			t.Errorf("static-analysis step %q has if %q: govulncheck must run unconditionally", s.Name, s.If)
		}
		body := s.Run
		for k, v := range s.Env {
			body += "\n" + k + "=" + v
		}
		low := strings.ToLower(body)
		for _, bad := range []string{"narrow", "exit 0", "skip"} {
			if strings.Contains(low, bad) {
				t.Errorf("static-analysis step %q mentions %q: govulncheck must not read the narrow answer or exit early\n%s", s.Name, bad, body)
			}
		}
	}
	if found == 0 {
		t.Fatal("ci.yml static-analysis has no step running scripts/ci/check-govulncheck.sh")
	}
}

func TestMGNarrowSkipTurnsOffOnlyItsLedger(t *testing.T) {
	g := loadPathGate(t, repoRoot(t))
	for _, ev := range []string{"merge_group", "pull_request", "push", "schedule"} {
		for _, full := range []string{"true", "false"} {
			for _, slim := range []string{"true", "false"} {
				for _, rel := range []string{"true", "false"} {
					for _, docs := range []string{"true", "false"} {
						out := map[string]string{"full_profile": full, "slim_enforce": slim, "closure_selftest_relevant": rel, "docs_only": docs, "adr_text_only": "false"}
						base := g.eval(t, ev, out)
						with := func(kv ...string) pgResult {
							m := maps.Clone(out)
							for i := 0; i < len(kv); i += 2 {
								m["steps.narrow.outputs."+kv[i]] = kv[i+1]
							}
							return g.eval(t, ev, m)
						}
						for _, ans := range []string{"run", "filter"} {
							if r := with("closures", ans, "conformance", "run"); r != base {
								t.Errorf("%s %v: closures=%s changed the steps: %+v, want %+v", ev, out, ans, r, base)
							}
						}
						r := with("closures", "skip")
						if r.selfClos || r.verifyClos || r.selfConf != base.selfConf || r.verifyConf != base.verifyConf {
							t.Errorf("%s %v: closures=skip gives %+v (base %+v): want both closure steps off, conformance unchanged", ev, out, r, base)
						}
						r = with("conformance", "skip")
						if r.selfConf || r.verifyConf || r.selfClos != base.selfClos || r.verifyClos != base.verifyClos {
							t.Errorf("%s %v: conformance=skip gives %+v (base %+v): want both conformance steps off, closures unchanged", ev, out, r, base)
						}
					}
				}
			}
		}
	}
}
