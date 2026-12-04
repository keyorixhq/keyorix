package encryption

import (
	"slices"
	"testing"
)

// The swept tables are part of the rotation protocol: a table added to (or
// removed from) sweptModels() without a protocol bump lets an older binary
// rotate the database and leave that table's rows under the retired DEK.
func TestDEKRotationProtocol_SweptTablesPinned(t *testing.T) {
	got := sweptTableNames(t, newTestDB(t))
	pinned, ok := dekRotationSweptTables[dekRotationProtocol]
	if !ok {
		t.Fatalf("dekRotationSweptTables has no entry for dekRotationProtocol %d: add %q under %d", dekRotationProtocol, got, dekRotationProtocol)
	}
	if !slices.Equal(got, pinned) {
		t.Fatalf("sweptModels() sweeps %q, but dekRotationProtocol %d pins %q: bump dekRotationProtocol, describe the new "+
			"protocol in rotation_protocol.go and add the new table list under the new number in dekRotationSweptTables "+
			"(never edit a released entry)", got, dekRotationProtocol, pinned)
	}
	for p := 2; p <= dekRotationProtocol; p++ {
		if !slices.IsSorted(dekRotationSweptTables[p]) || len(dekRotationSweptTables[p]) == 0 {
			t.Errorf("dekRotationSweptTables[%d] = %q: want a non-empty sorted list for every protocol from 2", p, dekRotationSweptTables[p])
		}
	}
}
