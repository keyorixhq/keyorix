package hostile

import (
	"runtime"
	"testing"
)

// nestedList is a list response whose first element holds a list of its own,
// so an oversized-list op on the inner list followed by one on the outer list
// multiplies (the shape of the replayed crasher, intake
// keyorixhq/fuzz-corpus#315).
const nestedList = `{"value":[{"id":"https://v.example/secrets/a","a":[{"x":1}]}],"nextLink":null}`

// TestMutateBodyServerAllocIsBounded pins O4's premise that the in-process fake
// server's own work is small. Ref indexes: 1 = value, 3 = value[0].a. The ops
// grow a (100x), then clone the grown element 5000x, twice: ~2M tree nodes and
// 400MB+ of allocation before the node budget, counted process-wide against the
// connector (KFZ-2026-205 family). The ops are hand built; no fuzz bytes.
func TestMutateBodyServerAllocIsBounded(t *testing.T) {
	p := Program{Ops: []Op{{Code: 7, A: 3, B: 0}, {Code: 7, A: 1, B: 1}, {Code: 7, A: 1, B: 1}}}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	out := p.MutateBody([]byte(nestedList))
	runtime.ReadMemStats(&m1)
	if d := m1.TotalAlloc - m0.TotalAlloc; d > 128<<20 {
		t.Fatalf("MutateBody allocated %d bytes for a %d byte body, want <= 128MiB (O4 budget is 256MiB flat)", d, len(out))
	}
}

// TestMutateBodyStillGrowsLists guards the other direction: the node budget
// must not switch the oversized-list op off for ordinary bodies, or the
// "list longer than the client reads" case would silently stop being tested.
func TestMutateBodyStillGrowsLists(t *testing.T) {
	p := Program{Ops: []Op{{Code: 7, A: 1, B: 2}}}
	root, err := ParseJSON(p.MutateBody([]byte(nestedList)))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(root.Kids[0].Kids); got != 60001 {
		t.Fatalf("value array has %d elements, want 60001", got)
	}
}
