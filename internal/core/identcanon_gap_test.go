package core

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/identcanon"
)

// The documented role gap is one direction only: uniqueness folds, the lookup is
// exact, so a Duplicate comes with "lookup finds nothing". The opposite direction
// (Created, yet lookup answers another role) is the dangerous one and must never
// be excused.
func TestKnownCanonGap_OnlyExcusesUniquenessFoldsLookupExact(t *testing.T) {
	const xid = 1
	for _, vclass := range []string{"case-upper", "raw"} {
		dup := identcanon.Violations(identcanon.Obs{Kind: "role", VClass: vclass, XID: xid, YOutcome: identcanon.Duplicate})
		if len(dup) != 1 || !knownCanonGap(dup[0]) {
			t.Errorf("%s: the documented direction (duplicate, lookup finds nothing) must be excused, got %v", vclass, dup)
		}
		created := identcanon.Violations(identcanon.Obs{Kind: "role", VClass: vclass, XID: xid, YOutcome: identcanon.Created,
			YID: 2, YBefore: identcanon.Found{OK: true, ID: xid}, XAfter: identcanon.Found{OK: true, ID: xid}, YAfter: identcanon.Found{OK: true, ID: 2}})
		if len(created) != 1 || created[0].Class != identcanon.SplitIdentity {
			t.Fatalf("%s: expected one SPLIT-IDENTITY, got %v", vclass, created)
		}
		if knownCanonGap(created[0]) {
			t.Errorf("%s: created-but-lookup-finds-another-role must NOT be excused: %s", vclass, created[0])
		}
	}
}
