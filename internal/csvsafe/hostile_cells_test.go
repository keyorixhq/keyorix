package csvsafe

import (
	"encoding/json"
	"os"
	"testing"
)

// hostileCell is one row of testdata/hostile_cells.json, the table shared with the CLI's copy of
// this function.
type hostileCell struct {
	Name string `json:"name"`
	In   string `json:"in"`
	Want string `json:"want"`
}

// TestNeutralize_HostileCellTable runs Neutralize over testdata/hostile_cells.json. The CLI module
// cannot import this package (see internal/depguard), so cli/internal/cliout carries a second
// implementation, cliout.CSVSafe, and TestCSVSafe_HostileCellTable runs that file through it.
// Both sides assert the same table, so the two implementations cannot disagree on any row without
// one of the tests failing. Change a trigger set in one place and this table fails in the other
// until the copy follows.
func TestNeutralize_HostileCellTable(t *testing.T) {
	raw, err := os.ReadFile("testdata/hostile_cells.json")
	if err != nil {
		t.Fatalf("read shared hostile-cell table: %v", err)
	}
	var cells []hostileCell
	if err := json.Unmarshal(raw, &cells); err != nil {
		t.Fatalf("decode shared hostile-cell table: %v", err)
	}
	if len(cells) < 30 {
		t.Fatalf("shared hostile-cell table has %d rows; it was truncated", len(cells))
	}
	for _, c := range cells {
		t.Run(c.Name, func(t *testing.T) {
			if got := Neutralize(c.In); got != c.Want {
				t.Fatalf("Neutralize(%q) = %q, want %q", c.In, got, c.Want)
			}
		})
	}
}
