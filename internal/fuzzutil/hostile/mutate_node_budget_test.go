package hostile

import (
	"runtime"
	"strings"
	"testing"
)

// identitiesBody is the shape of a list answer whose elements are small objects
// (5 nodes each). Ref indexes in pre-order: 0 root, 1 data, 2 machine_identities.
const identitiesBody = `{"data":{"machine_identities":[{"id":11,"name":"ci-runner","identity_type":"ci","state":"active"}]}}`

// idsBody is a list of scalars: the oversized-list op still grows it to 60001
// elements, so cross-copies of the root then reach the node cap. Ref indexes in
// pre-order: 0 root, 1 data, 2 ids, 3 the first id.
const idsBody = `{"data":{"ids":[1]}}`

// TestMutateBodyWorkIsBounded pins O4's premise that the in-process fake
// server's own work is small: the body is built inside the call under test, so
// whatever MutateBody allocates is charged to the connector (process-wide
// TotalAlloc). The first case grows a list of small objects 60000x (about 300k
// nodes, 5 MB: under the byte cap) and then cross-copies the grown subtree
// twice; before the node budget that allocated well past the limit (~335 MB for
// the replayed input) for a client that itself read at most its 10 MB cap
// (shape of intake keyorixhq/fuzz-corpus#470). The others grow a scalar list
// and then cross-copy the root, which only a pre-check on the crossover op
// refuses without building the tree and replaying the ops. The ops are hand
// built; no fuzz bytes. The limit is half of O4's flat 256 MiB allowance.
func TestMutateBodyWorkIsBounded(t *testing.T) {
	tests := []struct {
		name string
		body string
		ops  []Op
	}{
		{"intake-470", identitiesBody, []Op{{Code: 7, A: 2, B: 2}, {Code: 14, A: 1, B: 2}, {Code: 14, A: 0, B: 1}}},
		{"scalar-list-crossover", idsBody, []Op{{Code: 7, A: 2, B: 2}, {Code: 14, A: 3, B: 0}, {Code: 14, A: 3, B: 0}, {Code: 14, A: 3, B: 0}}},
		{"scalar-list-crossover-mixed", idsBody, []Op{{Code: 7, A: 2, B: 2}, {Code: 14, A: 3, B: 0}, {Code: 14, A: 5, B: 0}, {Code: 14, A: 7, B: 0}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := Program{Ops: tc.ops}
			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			out := p.MutateBody([]byte(tc.body))
			runtime.ReadMemStats(&m1)
			d := m1.TotalAlloc - m0.TotalAlloc
			t.Logf("alloc=%d MiB body=%d bytes", d>>20, len(out))
			if d > 128<<20 {
				t.Fatalf("MutateBody allocated %d bytes for a %d byte body, want <= 128MiB (O4 budget is 256MiB flat)", d, len(out))
			}
		})
	}
}

// TestMutateBodyCrossoverPastNodeCapIsRefused: a crossover that would take the
// tree past maxMutatedNodes is refused unapplied (not built and then replayed),
// and the ops after it with it, so the served body is the one before that op.
func TestMutateBodyCrossoverPastNodeCapIsRefused(t *testing.T) {
	// After op 7 the tree holds 60004 nodes; copying the root over the first id
	// gives 120007, the next copy 180010, the third would pass 200000.
	ops := []Op{{Code: 7, A: 2, B: 2}, {Code: 14, A: 3, B: 0}, {Code: 14, A: 3, B: 0}, {Code: 14, A: 3, B: 0}}
	root, err := ParseJSON(Program{Ops: ops}.MutateBody([]byte(idsBody)))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(root.refs()); n > maxMutatedNodes || n < 100_000 {
		t.Fatalf("body has %d nodes, want the first crossovers applied and the cap held (<= %d)", n, maxMutatedNodes)
	}
}

// TestMutateBodyPostOpNodeCapBackstop reaches the drop-after-apply path of
// MutateBody, which the op pre-checks make unreachable through applyOp, by
// feeding it a program whose op leaves the tree past the cap: a body that
// already is past it.
func TestMutateBodyPostOpNodeCapBackstop(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"d":[`)
	for i := 0; i < maxMutatedNodes+10; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('1')
	}
	sb.WriteString(`]}`)
	// Op 12 (canary string) replaces the first list element (ref 2); the tree
	// stays past the cap, so the op is dropped and the rebuilt tree is the input.
	p := Program{Ops: []Op{{Code: 12, A: 2, B: 0}}}
	root, err := ParseJSON(p.MutateBody([]byte(sb.String())))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range root.refs() {
		if r.n.K == KStr && r.n.S == Canary {
			t.Fatal("op applied although the tree was past maxMutatedNodes")
		}
	}
}

// TestMutateBodyNodeBudgetDropsOpAndRest: an oversized-list op whose result
// would pass the node budget (maxMutatedNodes) is refused unapplied, and the
// ops after it with it, so the served body is the one before that op.
func TestMutateBodyNodeBudgetDropsOpAndRest(t *testing.T) {
	p := Program{Ops: []Op{{Code: 7, A: 2, B: 2}, {Code: 12, A: 1, B: 0}}}
	root, err := ParseJSON(p.MutateBody([]byte(identitiesBody)))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(root.refs()); n != 8 {
		t.Fatalf("body has %d nodes: the op after the refused one was applied", n)
	}
}

// TestMutateBodyStillGrowsScalarLists guards the other direction: the node
// budget must not switch the oversized-list op off for lists of scalars, or the
// "list longer than the client reads" case would silently stop being tested.
func TestMutateBodyStillGrowsScalarLists(t *testing.T) {
	p := Program{Ops: []Op{{Code: 7, A: 2, B: 2}}}
	root, err := ParseJSON(p.MutateBody([]byte(`{"data":{"ids":[1]}}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(root.Kids[0].Kids[0].Kids); got != 60001 {
		t.Fatalf("ids has %d elements, want 60001", got)
	}
}
