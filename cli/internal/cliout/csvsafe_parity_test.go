package cliout

import (
	"encoding/json"
	"os"
	"testing"
)

// hostileCellsPath is the table shared with the server's copy of this function,
// internal/csvsafe.Neutralize. This module cannot import that package (see internal/depguard),
// so the two implementations are kept in step by both running the same table.
const hostileCellsPath = "../../../internal/csvsafe/testdata/hostile_cells.json"

// TestCSVSafe_HostileCellTable runs CSVSafe over the shared table. Its twin in internal/csvsafe
// (TestNeutralize_HostileCellTable) runs the same rows through Neutralize, so a trigger added,
// dropped or widened in only one of the two fails here or there.
func TestCSVSafe_HostileCellTable(t *testing.T) {
	raw, err := os.ReadFile(hostileCellsPath)
	if err != nil {
		t.Fatalf("read shared hostile-cell table: %v", err)
	}
	var cells []struct {
		Name string `json:"name"`
		In   string `json:"in"`
		Want string `json:"want"`
	}
	if err := json.Unmarshal(raw, &cells); err != nil {
		t.Fatalf("decode shared hostile-cell table: %v", err)
	}
	if len(cells) < 30 {
		t.Fatalf("shared hostile-cell table has %d rows; it was truncated", len(cells))
	}
	for _, c := range cells {
		t.Run(c.Name, func(t *testing.T) {
			if got := CSVSafe(c.In); got != c.Want {
				t.Fatalf("CSVSafe(%q) = %q, want %q", c.In, got, c.Want)
			}
		})
	}
}
