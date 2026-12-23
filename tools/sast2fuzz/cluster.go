package sast2fuzz

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/types"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// Cluster is a group of alerts that share a chokepoint: a function that
// dominates every alert's enclosing function in the call graph.
type Cluster struct {
	ID         string
	Chokepoint string // SSA name of the dominator
	Entry      Target
	Alerts     []Alert
}

// ClusterOptions configures ClusterAlerts.
type ClusterOptions struct {
	Root     string   // module root
	Patterns []string // package patterns; must cover every caller (default ./...)
	Algo     string   // "vta" (default, CHA refined by VTA) or "cha"
	Min      int      // minimum alerts per cluster (default 2)
	Env      []string // environment for go list (nil: inherit)
}

// ClusterResult is the plan plus the evidence behind each placement.
type ClusterResult struct {
	Plan   *Plan
	Chains map[string][]string // alert id -> dominator chain, sink function first
	Funcs  int                 // call-graph nodes
}

// ClusterAlerts groups alerts by their deepest shared call-graph dominator and
// plans one harness per cluster (entering at the chokepoint, all beacons
// listed) and one per remaining alert (entering at its enclosing function).
//
// What it does NOT prove: dominance is computed over the call graph of the
// loaded packages only, without tests. A caller outside Patterns (another
// module, reflection, a plugin) is invisible, and could bypass the reported
// chokepoint; that is why packages with load errors fail the run instead of
// silently dropping their call edges. Callbacks invoked from dependency code
// are entry points (their callers are not built), which is conservative.
// A closure is treated as called by the function that creates it.
func ClusterAlerts(opts ClusterOptions, module string, alerts []Alert) (*ClusterResult, error) {
	if len(opts.Patterns) == 0 {
		opts.Patterns = []string{"./..."}
	}
	if opts.Min < 2 {
		opts.Min = 2
	}
	absRoot, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, err
	}
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedModule,
		Dir: absRoot,
		Env: opts.Env,
	}
	pkgs, err := packages.Load(cfg, opts.Patterns...)
	if err != nil {
		return nil, err
	}
	var loadErrs []string
	for _, p := range pkgs {
		for _, e := range p.Errors {
			loadErrs = append(loadErrs, e.Error())
		}
	}
	if len(loadErrs) > 0 {
		return nil, fmt.Errorf("%d package load error(s); a missing package hides call edges and could fake a chokepoint, so refusing (first: %s)", len(loadErrs), loadErrs[0])
	}
	prog, _ := ssautil.Packages(pkgs, ssa.InstantiateGenerics)
	prog.Build()

	var cg *callgraph.Graph
	switch opts.Algo {
	case "", "vta":
		cg = vta.CallGraph(ssautil.AllFunctions(prog), cha.CallGraph(prog))
	case "cha":
		cg = cha.CallGraph(prog)
	default:
		return nil, fmt.Errorf("unknown -algo %q (want vta or cha)", opts.Algo)
	}

	g := newDomGraph(cg)
	idom := g.dominators()

	inModule := func(fn *ssa.Function) bool {
		for fn.Parent() != nil {
			fn = fn.Parent()
		}
		if fn.Pkg == nil {
			return false
		}
		p := fn.Pkg.Pkg.Path()
		return p == module || strings.HasPrefix(p, module+"/")
	}
	eligible := func(fn *ssa.Function) bool {
		return fn.Synthetic == "" && fn.Parent() == nil && inModule(fn) && fn.Name() != "init"
	}

	// Locate each alert's innermost enclosing function by source span.
	type span struct {
		l1, l2 int
		fn     *ssa.Function
	}
	spans := map[string][]span{}
	for _, fn := range g.funcs[1:] {
		if fn.Syntax() == nil || !inModule(fn) {
			continue
		}
		p1, p2 := prog.Fset.Position(fn.Syntax().Pos()), prog.Fset.Position(fn.Syntax().End())
		rel, err := filepath.Rel(absRoot, p1.Filename)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		spans[rel] = append(spans[rel], span{p1.Line, p2.Line, fn})
	}
	res := &ClusterResult{Chains: map[string][]string{}, Funcs: len(g.funcs)}
	chain := map[string][]int{}
	count := map[int]int{}
	var placed, unplaced []Alert
	for _, a := range alerts {
		if a.Skip != "" {
			unplaced = append(unplaced, a)
			continue
		}
		var best *span
		for i, s := range spans[a.File] {
			if s.l1 <= a.Line && a.Line <= s.l2 && (best == nil || s.l2-s.l1 < best.l2-best.l1) {
				best = &spans[a.File][i]
			}
		}
		if best == nil {
			unplaced = append(unplaced, a)
			continue
		}
		var c []int
		for n := g.index[best.fn]; n != domRoot; n = idom[n] {
			if n < 0 { // unreachable cannot happen: every node is reachable from the virtual root
				break
			}
			c = append(c, n)
			count[n]++
			res.Chains[a.ID] = append(res.Chains[a.ID], g.funcs[n].String())
		}
		chain[a.ID] = c
		placed = append(placed, a)
	}

	// Each alert goes to its deepest eligible dominator shared by >= Min alerts.
	groups := map[int][]Alert{}
	var singles []Alert
	for _, a := range placed {
		pick := -1
		for _, n := range chain[a.ID] {
			if count[n] >= opts.Min && eligible(g.funcs[n]) {
				pick = n
				break
			}
		}
		if pick < 0 {
			singles = append(singles, a)
			continue
		}
		groups[pick] = append(groups[pick], a)
	}
	plan := &Plan{Module: module}
	keys := make([]int, 0, len(groups))
	for n := range groups {
		keys = append(keys, n)
	}
	sort.Ints(keys) // node index order is the sorted function-name order: deterministic
	for _, n := range keys {
		as := groups[n]
		if len(as) < opts.Min {
			singles = append(singles, as...)
			continue
		}
		SortAlerts(as)
		ids := make([]string, len(as))
		for i, a := range as {
			ids[i] = a.ID
		}
		sum := sha256.Sum256([]byte("cluster\x00" + strings.Join(ids, "\x00")))
		cl := Cluster{ID: hex.EncodeToString(sum[:])[:12], Chokepoint: g.funcs[n].String(), Entry: targetOf(g.funcs[n], module), Alerts: as}
		plan.Clusters = append(plan.Clusters, cl)
		plan.addHarness(opts.Root, "", "", as, cl.ID, &cl.Entry)
	}
	rest := append(singles, unplaced...)
	SortAlerts(rest)
	for _, a := range rest {
		if a.Skip != "" {
			plan.Rows = append(plan.Rows, ManifestRow{Alert: a, Status: "skipped:" + a.Skip})
			continue
		}
		plan.addHarness(opts.Root, a.Kind, a.ID, []Alert{a}, "", nil)
	}
	res.Plan = plan
	return res, nil
}

// targetOf describes an SSA function as a harness entry.
func targetOf(fn *ssa.Function, module string) Target {
	pkg := fn.Pkg.Pkg
	qual := func(p *types.Package) string {
		if p == pkg {
			return ""
		}
		return p.Name()
	}
	t := Target{PkgDir: strings.TrimPrefix(strings.TrimPrefix(pkg.Path(), module), "/"), PkgName: pkg.Name(), Name: fn.Name()}
	if t.PkgDir == "" {
		t.PkgDir = "."
	}
	sig := fn.Signature
	t.Generic = fn.TypeParams().Len() > 0 || len(fn.TypeArgs()) > 0
	if r := sig.Recv(); r != nil {
		t.Recv = types.TypeString(r.Type(), qual)
		t.Generic = t.Generic || strings.Contains(t.Recv, "[")
	}
	for v := range sig.Params().Variables() {
		t.Params = append(t.Params, types.TypeString(v.Type(), qual))
	}
	if sig.Variadic() && len(t.Params) > 0 {
		t.Params[len(t.Params)-1] = "..." + strings.TrimPrefix(t.Params[len(t.Params)-1], "[]")
	}
	t.Results = sig.Results().Len()
	return t
}

// ClustersTSV renders CLUSTERS.tsv.
func (p *Plan) ClustersTSV() []byte {
	var b bytes.Buffer
	b.WriteString("cluster\tchokepoint\tharness\talerts\tsinks\n")
	for _, c := range p.Clusters {
		var ids, sinks []string
		for _, a := range c.Alerts {
			ids = append(ids, a.ID)
			sinks = append(sinks, fmt.Sprintf("%s:%d", a.File, a.Line))
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\n", c.ID, c.Chokepoint, "FuzzSASTCluster_"+c.ID, strings.Join(ids, ","), strings.Join(sinks, ","))
	}
	return b.Bytes()
}

const domRoot = 0 // virtual entry node

// domGraph is the call graph with a virtual root (node 0) whose successors
// are the entry points: functions with no callers, plus any function only
// reachable through a caller-less cycle. Node indices follow the sorted
// function names so every traversal is deterministic.
type domGraph struct {
	funcs []*ssa.Function // index 0 is nil (the virtual root)
	index map[*ssa.Function]int
	succ  [][]int
	pred  [][]int
}

func newDomGraph(cg *callgraph.Graph) *domGraph {
	var fns []*ssa.Function
	for fn := range cg.Nodes {
		if fn != nil {
			fns = append(fns, fn)
		}
	}
	sort.SliceStable(fns, func(i, j int) bool {
		si, sj := fns[i].String(), fns[j].String()
		if si != sj {
			return si < sj
		}
		return fns[i].Pos() < fns[j].Pos()
	})
	g := &domGraph{funcs: append([]*ssa.Function{nil}, fns...), index: map[*ssa.Function]int{}}
	for i, fn := range g.funcs[1:] {
		g.index[fn] = i + 1
	}
	n := len(g.funcs)
	g.succ, g.pred = make([][]int, n), make([][]int, n)
	seen := map[[2]int]bool{}
	add := func(a, b int) {
		if a == b || seen[[2]int{a, b}] {
			return
		}
		seen[[2]int{a, b}] = true
		g.succ[a] = append(g.succ[a], b)
		g.pred[b] = append(g.pred[b], a)
	}
	for _, fn := range fns {
		for _, e := range cg.Nodes[fn].Out {
			if e.Callee.Func != nil {
				add(g.index[fn], g.index[e.Callee.Func])
			}
		}
		if p := fn.Parent(); p != nil { // a closure runs only after its creator ran
			if pi, ok := g.index[p]; ok {
				add(pi, g.index[fn])
			}
		}
	}
	// A caller-less method-set wrapper of an unexported method is dead, not an
	// entry: only same-package interface dispatch can reach it (CHA already has
	// those edges) and reflection cannot call unexported methods. Treating it as
	// an entry would fake a bypass around the method's real callers.
	dead := make([]bool, n)
	for i := 1; i < n; i++ {
		fn := g.funcs[i]
		if obj := fn.Object(); len(g.pred[i]) == 0 && strings.HasPrefix(fn.Synthetic, "wrapper for") && obj != nil && !obj.Exported() {
			dead[i] = true
		}
	}
	for i := 1; i < n; i++ {
		if len(g.pred[i]) == 0 && !dead[i] {
			add(domRoot, i)
		}
	}
	// Caller-less cycles: anything still unreachable becomes an entry too.
	for {
		reach := g.reachable()
		added := false
		for i := 1; i < n; i++ {
			if !reach[i] && !dead[i] {
				add(domRoot, i)
				added = true
				break // one at a time: the rest of its cycle becomes reachable through it
			}
		}
		if !added {
			break
		}
	}
	for i := range g.succ {
		sort.Ints(g.succ[i])
		sort.Ints(g.pred[i])
	}
	return g
}

func (g *domGraph) reachable() []bool {
	seen := make([]bool, len(g.funcs))
	stack := []int{domRoot}
	seen[domRoot] = true
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, w := range g.succ[v] {
			if !seen[w] {
				seen[w] = true
				stack = append(stack, w)
			}
		}
	}
	return seen
}

// dominators returns the immediate dominator of every node (Cooper, Harvey,
// Kennedy, "A Simple, Fast Dominance Algorithm"), idom[root] == root.
func (g *domGraph) dominators() []int { return domIdom(g.succ, g.pred) }

// domIdom computes immediate dominators from node 0 over explicit edge lists;
// unreachable nodes get -1.
func domIdom(succ, pred [][]int) []int {
	n := len(succ)
	post := make([]int, n) // postorder number
	for i := range post {
		post[i] = -1
	}
	var order []int // postorder
	type frame struct{ v, i int }
	visited := make([]bool, n)
	stack := []frame{{0, 0}}
	visited[0] = true
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.i < len(succ[top.v]) {
			w := succ[top.v][top.i]
			top.i++
			if !visited[w] {
				visited[w] = true
				stack = append(stack, frame{w, 0})
			}
			continue
		}
		post[top.v] = len(order)
		order = append(order, top.v)
		stack = stack[:len(stack)-1]
	}
	idom := make([]int, n)
	for i := range idom {
		idom[i] = -1
	}
	idom[0] = 0
	intersect := func(a, b int) int {
		for a != b {
			for post[a] < post[b] {
				a = idom[a]
			}
			for post[b] < post[a] {
				b = idom[b]
			}
		}
		return a
	}
	for changed := true; changed; {
		changed = false
		for _, v := range slices.Backward(order) { // reverse postorder
			if v == 0 {
				continue
			}
			nd := -1
			for _, p := range pred[v] {
				if idom[p] < 0 {
					continue
				}
				if nd < 0 {
					nd = p
				} else {
					nd = intersect(p, nd)
				}
			}
			if nd >= 0 && idom[v] != nd {
				idom[v] = nd
				changed = true
			}
		}
	}
	return idom
}
