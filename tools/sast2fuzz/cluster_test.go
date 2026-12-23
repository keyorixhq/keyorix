package sast2fuzz

import (
	"reflect"
	"strings"
	"testing"
)

func clusterSynth(t *testing.T, root, algo string, alerts []Alert) *ClusterResult {
	t.Helper()
	res, err := ClusterAlerts(ClusterOptions{Root: root, Algo: algo, Env: toolEnv}, "example.com/synth", alerts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func chokepoints(p *Plan) map[string][]string {
	out := map[string][]string{}
	for _, c := range p.Clusters {
		for _, a := range c.Alerts {
			out[c.Chokepoint] = append(out[c.Chokepoint], a.Kind)
		}
	}
	return out
}

// TestClusterAlerts_Synth: the sql and path sinks share authz.Authorize; the
// decode and crypto sinks share their only caller api.HandleImport; the ssrf
// sinks (separate entries) and the command sink (two callers of api.run) stay
// single-alert harnesses. Both call-graph algorithms agree on this shape.
func TestClusterAlerts_Synth(t *testing.T) {
	root := synthRoot(t)
	want := map[string][]string{
		"example.com/synth/authz.Authorize":  {KindSQL, KindPath},
		"example.com/synth/api.HandleImport": {KindDeser, KindCrypto},
	}
	for _, algo := range []string{"vta", "cha"} {
		res := clusterSynth(t, root, algo, loadFixtures(t, root))
		if got := chokepoints(res.Plan); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: clusters %v, want %v", algo, got, want)
		}
		// 2 cluster harnesses + run, Fetch, Probe.
		if len(res.Plan.Harness) != 5 {
			t.Errorf("%s: %d harnesses, want 5", algo, len(res.Plan.Harness))
		}
		if c := strings.Join(res.Chains[AlertID(KindSQL, "store/store.go", 16)], " <- "); c != "example.com/synth/store.Query <- example.com/synth/authz.Authorize" {
			t.Errorf("%s: sql chain %q", algo, c)
		}
		emitted := 0
		for _, r := range res.Plan.Rows {
			if !strings.HasPrefix(r.Status, "skipped") {
				emitted++
			}
		}
		if emitted != 7 || len(res.Plan.Rows) != 12 {
			t.Errorf("%s: %d rows (%d emitted), want 12 (7)", algo, len(res.Plan.Rows), emitted)
		}
	}
}

func TestClusterAlerts_GoldenCompiles(t *testing.T) {
	root := synthRoot(t)
	res := clusterSynth(t, root, "vta", loadFixtures(t, root))
	files, err := res.Plan.Files()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "cluster", files)
	for _, h := range res.Plan.Harness {
		if h.Cluster == "" {
			continue
		}
		src, _ := h.Render()
		for _, a := range h.Alerts { // one harness carries every beacon of its cluster
			if !strings.Contains(string(src), "//sast2fuzz:beacon id="+a.ID+" ") {
				t.Errorf("%s: missing beacon %s", h.Fuzz, a.ID)
			}
		}
	}
	if _, err := res.Plan.Write(root); err != nil {
		t.Fatal(err)
	}
	vetCompileOnly(t, root)
}

// TestClusterAlerts_SinksOnly uses SARIF-free sink positions, as for the real
// chokepoint checks, and the Min threshold.
func TestClusterAlerts_SinksOnly(t *testing.T) {
	root := synthRoot(t)
	var as []Alert
	for _, s := range []string{"store/store.go:16:sql", "store/store.go:21:path", "egress/egress.go:31:ssrf"} {
		a, err := ParseSinkSpec(s)
		if err != nil {
			t.Fatal(err)
		}
		as = append(as, a)
	}
	res := clusterSynth(t, root, "vta", as)
	if got := chokepoints(res.Plan); !reflect.DeepEqual(got, map[string][]string{"example.com/synth/authz.Authorize": {KindSQL, KindPath}}) {
		t.Errorf("clusters %v", got)
	}
	res, err := ClusterAlerts(ClusterOptions{Root: root, Min: 3, Env: toolEnv}, "example.com/synth", as)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Plan.Clusters) != 0 || len(res.Plan.Harness) != 3 {
		t.Errorf("min=3: %d clusters, %d harnesses; want 0 and 3", len(res.Plan.Clusters), len(res.Plan.Harness))
	}
}

// TestClusterAlerts_UnexportedWrapperIsNotAnEntry: ssa builds a caller-less
// (*guard).deny wrapper for the pointer method set; taken as an entry point it
// would fake a bypass, so deny's only real caller must still dominate it.
func TestClusterAlerts_UnexportedWrapperIsNotAnEntry(t *testing.T) {
	root := synthRoot(t)
	a, err := ParseSinkSpec("authz/authz.go:40:command")
	if err != nil {
		t.Fatal(err)
	}
	for _, algo := range []string{"vta", "cha"} {
		res := clusterSynth(t, root, algo, []Alert{a})
		want := "(example.com/synth/authz.guard).deny <- example.com/synth/authz.Authorize"
		if got := strings.Join(res.Chains[a.ID], " <- "); got != want {
			t.Errorf("%s: chain %q, want %q", algo, got, want)
		}
	}
}

// TestClusterAlerts_RefusesLoadErrors: a package that does not type-check
// hides its call edges, so the run must fail rather than report chokepoints.
func TestClusterAlerts_RefusesLoadErrors(t *testing.T) {
	root := synthRoot(t)
	if err := writeFile(root, "api/broken.go", "package api\n\nfunc Broken() { undefinedCall() }\n"); err != nil {
		t.Fatal(err)
	}
	_, err := ClusterAlerts(ClusterOptions{Root: root, Env: toolEnv}, "example.com/synth", loadFixtures(t, root))
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("load error not refused: %v", err)
	}
}

func TestDomIdom(t *testing.T) {
	build := func(n int, edges [][2]int) ([][]int, [][]int) {
		succ, pred := make([][]int, n), make([][]int, n)
		for _, e := range edges {
			succ[e[0]] = append(succ[e[0]], e[1])
			pred[e[1]] = append(pred[e[1]], e[0])
		}
		return succ, pred
	}
	cases := []struct {
		name  string
		n     int
		edges [][2]int
		want  []int
	}{
		// 0 -> 1 -> {2,3} -> 4: the diamond join is dominated by 1, not 2 or 3.
		{"diamond", 5, [][2]int{{0, 1}, {1, 2}, {1, 3}, {2, 4}, {3, 4}}, []int{0, 0, 1, 1, 1}},
		// Two entries reach 3 through 2: 2 is the chokepoint.
		{"funnel", 5, [][2]int{{0, 1}, {0, 4}, {1, 2}, {4, 2}, {2, 3}}, []int{0, 0, 0, 2, 0}},
		// A loop 1 <-> 2 with an exit to 3, and node 4 unreachable.
		{"loop+unreachable", 5, [][2]int{{0, 1}, {1, 2}, {2, 1}, {2, 3}}, []int{0, 0, 1, 2, -1}},
		// A bypass edge 0 -> 3 removes 2 as dominator of 3.
		{"bypass", 4, [][2]int{{0, 1}, {1, 2}, {2, 3}, {0, 3}}, []int{0, 0, 1, 0}},
	}
	for _, c := range cases {
		succ, pred := build(c.n, c.edges)
		if got := domIdom(succ, pred); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: idom %v, want %v", c.name, got, c.want)
		}
	}
}
