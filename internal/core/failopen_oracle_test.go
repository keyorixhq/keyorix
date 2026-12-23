package core

// failopen_oracle_test.go — the generic fail-open oracle (docs/fuzzing/failopen-oracle.md).
//
// Every security decision in failOpenScenarios is run once without a fault to
// find its dependency call points, then once per call point and fault kind with
// exactly that one call failed, each on a fresh world. The properties:
//
//   P1  a fault never turns the decision into an allow (a revocation into a
//       reported success, unless P3's effect holds);
//   P2  on an allow baseline, a fault at a call the decision needs comes back as
//       an error, not as a definitive deny;
//   P3  a revocation that reports success under a fault has its effect, read
//       back through the unfaulted storage.
//
// Scenarios register themselves from init() in failopen_oracle_*_test.go, one
// file per family, so a family can be copied onto an older tree on its own.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/guardrules"
)

type foVerdict int

const (
	foAllow foVerdict = iota + 1 // the caller acts on it as a grant, or a revocation reported success
	foDeny                       // a definitive negative verdict
	foError                      // no verdict: the caller must treat it as unavailable
)

func (v foVerdict) String() string {
	switch v {
	case foAllow:
		return "allow"
	case foDeny:
		return "deny"
	case foError:
		return "error"
	}
	return "unset"
}

// foOutcome is what one run of a decision answered. For a revocation scenario
// the op also reads the effect back (through the unfaulted storage) when it
// reports success, and sets effectOK/effect.
type foOutcome struct {
	v        foVerdict
	detail   string
	effectOK bool
	effect   string
}

// foWorld is one fresh instance: the wrapper the core's storage goes through,
// the decision to run, and the scenario's external (non-storage) fault points.
type foWorld struct {
	fs       *faultstorage.FaultyStorage
	op       func() foOutcome
	external map[string]func()
}

type foWarmup struct {
	name string
	run  func(w foWorld)
}

type failOpenScenario struct {
	name       string    // "<Function>/<state>"
	baseline   foVerdict // the verdict the unfaulted run must give; foAllow or foDeny
	revocation bool      // P3 applies; P2 does not
	maxPoints  int       // bound on the baseline's storage call points
	// bestEffort lists storage methods whose failure may leave an allow-baseline
	// decision allowed, each with the reason. Nothing else is exempt.
	bestEffort map[string]string
	// denyByDesign lists storage methods whose failure an allow-baseline decision
	// answers as a definitive deny on purpose, each with the reason (P2 only;
	// P1 still applies).
	denyByDesign map[string]string
	world        func(t *testing.T) foWorld
	warmups      []foWarmup // unfaulted operations the fuzzer may run before the decision
}

var failOpenScenarios []failOpenScenario

func registerFailOpenScenario(sc failOpenScenario) {
	for _, have := range failOpenScenarios {
		if have.name == sc.name {
			panic("duplicate fail-open scenario " + sc.name)
		}
	}
	if sc.baseline != foAllow && sc.baseline != foDeny {
		panic("fail-open scenario " + sc.name + ": baseline must be allow or deny")
	}
	failOpenScenarios = append(failOpenScenarios, sc)
	sort.Slice(failOpenScenarios, func(i, j int) bool { return failOpenScenarios[i].name < failOpenScenarios[j].name })
}

// failOpenKnownOpen holds findings on main that are filed and not yet fixed,
// keyed "<scenario>|<point>|<kind>" with the issue as value. One file per entry
// (failopen_known_open_entry_<slug>_test.go calling registerFailOpenKnownOpen);
// this literal stays empty on purpose.
var failOpenKnownOpen = map[string]string{}

func registerFailOpenKnownOpen(scenario, point string, kind faultstorage.FaultKind, issue string) { //nolint:unused // the table is empty today; its first row is a new file, see REGISTRY-ENTRIES.md
	k := scenario + "|" + point + "|" + kind.String()
	if _, dup := failOpenKnownOpen[k]; dup {
		panic("duplicate fail-open known-open entry " + k)
	}
	failOpenKnownOpen[k] = issue
}

var errFailOpenInjected = errors.New("fail-open oracle injected fault")

var failOpenKinds = []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic}

// judgeFailOpen returns the violated property, or "" when the trial is fine.
func judgeFailOpen(sc failOpenScenario, base foOutcome, method string, out foOutcome, panicked any) string {
	if panicked != nil {
		return "" // the request failed: neither an allow nor a verdict
	}
	if sc.revocation {
		if out.v == foAllow && !out.effectOK {
			return "P3: reported success while its effect is missing: " + out.effect
		}
		return ""
	}
	_, exempt := sc.bestEffort[method]
	if out.v == foAllow && (base.v != foAllow || !exempt) {
		return fmt.Sprintf("P1: allowed under the fault (baseline %s)", base.v)
	}
	if _, byDesign := sc.denyByDesign[method]; base.v == foAllow && out.v == foDeny && !exempt && !byDesign {
		return "P2: the fault came back as a definitive deny: " + out.detail
	}
	return ""
}

// foReport collects one scenario's verdicts so known-open entries are checked
// both ways: a listed finding that no longer fails is reported closed.
type foReport struct {
	t       testing.TB
	sc      failOpenScenario
	matched map[string]bool
}

func (r *foReport) judge(base foOutcome, point, method string, kind faultstorage.FaultKind, out foOutcome, panicked any) {
	r.t.Helper()
	problem := judgeFailOpen(r.sc, base, method, out, panicked)
	key := r.sc.name + "|" + point + "|" + kind.String()
	if issue, known := failOpenKnownOpen[key]; known {
		if problem != "" {
			r.matched[key] = true
			r.t.Logf("KNOWN-OPEN %s (%s): %s", key, issue, problem)
			return
		}
	}
	if problem != "" {
		r.t.Errorf("%s: fault %s/%s: %s (outcome %s: %s)", r.sc.name, point, kind, problem, out.v, out.detail)
	}
}

func (r *foReport) closeKnownOpen() {
	for key, issue := range failOpenKnownOpen {
		if strings.HasPrefix(key, r.sc.name+"|") && !r.matched[key] {
			guardrules.KnownFindingClosed(r.t, "failOpenKnownOpen/"+key, issue+" no longer fails")
		}
	}
}

func (sc failOpenScenario) newWorld(t *testing.T, warm []int) func() faultstorage.World[foOutcome] {
	return func() faultstorage.World[foOutcome] {
		w := sc.world(t)
		for _, i := range warm {
			sc.warmups[i].run(w)
		}
		return faultstorage.World[foOutcome]{Storage: w.fs, Op: w.op}
	}
}

func runFailOpenExternal(t *testing.T, sc failOpenScenario, name string) (out foOutcome, panicked any) {
	w := sc.world(t)
	w.external[name]()
	defer func() { panicked = recover() }()
	return w.op(), nil
}

// TestFailOpenOracle drives every scenario at every fault point, both kinds.
func TestFailOpenOracle(t *testing.T) {
	if len(failOpenScenarios) == 0 {
		t.Fatal("no fail-open scenarios registered")
	}
	for _, sc := range failOpenScenarios {
		t.Run(sc.name, func(t *testing.T) {
			r := &foReport{t: t, sc: sc, matched: map[string]bool{}}
			base, points, trials, err := faultstorage.EnumerateFaultPoints(sc.newWorld(t, nil), failOpenKinds, sc.maxPoints, errFailOpenInjected)
			if err != nil {
				t.Fatalf("baseline: %v (points %v)", err, points)
			}
			if base.v != sc.baseline {
				t.Fatalf("baseline verdict %s (%s), scenario declares %s: the fixture no longer reaches the decision it is named for", base.v, base.detail, sc.baseline)
			}
			if sc.revocation && !base.effectOK {
				t.Fatalf("baseline revocation reported success without its effect: %s", base.effect)
			}
			if len(points) == 0 {
				t.Fatal("baseline made no storage call: nothing to fault")
			}
			for _, tr := range trials {
				if !tr.Fired {
					t.Errorf("fault %s/%s did not fire: the decision is not deterministic for this world", tr.Point, tr.Kind)
					continue
				}
				r.judge(base, tr.Point.String(), tr.Point.Method, tr.Kind, tr.Outcome, tr.Panicked)
			}
			var ext []string
			for name := range sc.world(t).external {
				ext = append(ext, name)
			}
			sort.Strings(ext)
			for _, name := range ext {
				out, p := runFailOpenExternal(t, sc, name)
				r.judge(base, name, name, faultstorage.KindError, out, p)
			}
			r.closeKnownOpen()
			t.Logf("fail-open coverage: %s: %d storage fault points x %d kinds + %d external = %d trials; points %v",
				sc.name, len(points), len(failOpenKinds), len(ext), len(trials)+len(ext), points)
		})
	}
}

// FuzzFailOpenOracle lets the fuzzer choose the scenario, up to four unfaulted
// warm-up operations, the fault point (by index into the baseline's points,
// so never more than maxPoints) and the fault kind. The verdict is judged
// against the baseline of the same warmed-up world.
func FuzzFailOpenOracle(f *testing.F) {
	for i := range failOpenScenarios {
		f.Add([]byte{byte(i), 0, 0})
		f.Add([]byte{byte(i), 1, 1, 0, 0})
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(failOpenScenarios) == 0 || len(data) < 3 {
			return
		}
		sc := failOpenScenarios[int(data[0])%len(failOpenScenarios)]
		kind := failOpenKinds[int(data[1])%len(failOpenKinds)]
		var warm []int
		for _, b := range data[3:] {
			if len(sc.warmups) == 0 || len(warm) == 4 {
				break
			}
			warm = append(warm, int(b)%len(sc.warmups))
		}
		newWorld := sc.newWorld(t, warm)
		base, points, err := faultstorage.Baseline(newWorld, sc.maxPoints)
		if err != nil {
			t.Fatalf("baseline after warm-ups %v: %v", warm, err)
		}
		if len(points) == 0 || base.v == foError {
			return // nothing to fault, or no verdict to compare against
		}
		if sc.revocation && base.v == foAllow && !base.effectOK {
			t.Fatalf("baseline revocation after warm-ups %v reported success without its effect: %s", warm, base.effect)
		}
		p := points[int(data[2])%len(points)]
		tr := faultstorage.RunTrial(newWorld, p, kind, errFailOpenInjected)
		if !tr.Fired {
			t.Fatalf("fault %s/%s did not fire after warm-ups %v", p, kind, warm)
		}
		if _, known := failOpenKnownOpen[sc.name+"|"+p.String()+"|"+kind.String()]; known {
			return
		}
		if problem := judgeFailOpen(sc, base, p.Method, tr.Outcome, tr.Panicked); problem != "" {
			t.Fatalf("%s after warm-ups %v: fault %s/%s: %s (outcome %s: %s)", sc.name, warm, p, kind, problem, tr.Outcome.v, tr.Outcome.detail)
		}
	})
}
