package docsdrift

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// vendorConfirmMarker is the literal the pilot-pack documents use for a decision
// only the vendor can take. While one remains, the page it sits on says "do not
// quote this to a customer, a reporter or a regulator".
const vendorConfirmMarker = "VENDOR TO CONFIRM"

// pilotPackFiles are the documents handed to a pilot customer or an auditor with
// the pilot pack. The list is explicit on purpose: a file that is renamed or
// removed must be dropped here in the same change (TestPilotPackFilesExist), so
// the guard cannot go quiet by scanning nothing.
var pilotPackFiles = []string{
	"SECURITY.md",
	"docs/SECURITY.md",
	"docs/operations/incident-response.md",
	"docs/operations/incident-tabletop-1.md",
	"docs/security/incident-response-plan.md",
	"docs/security/cra-reporting-process.md",
}

// vendorMarkerLines returns the 1-based numbers of the lines of src that carry
// the marker. A line with two markers counts once: the unit is "a line a
// reviewer must still open", the same unit `rg -n` reports.
func vendorMarkerLines(src string) []int {
	var hits []int
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, vendorConfirmMarker) {
			hits = append(hits, i+1)
		}
	}
	return hits
}

// TestPilotPackHasNoVendorToConfirmMarkers fails while any pilot-pack file still
// carries an open `[VENDOR TO CONFIRM]` decision. It does not judge whether the
// text that replaced a marker is right (that is the owner's decision), and it
// does not scan files outside pilotPackFiles.
func TestPilotPackHasNoVendorToConfirmMarkers(t *testing.T) {
	g := guardrules.Rollout(t)
	root := repoRoot(t)
	for _, rel := range pilotPackFiles {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- fixed list, repo root
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		for _, n := range vendorMarkerLines(string(data)) {
			g.Errorf("%s:%d still carries an open %s marker: answer it or leave the page marked as a draft", rel, n, vendorConfirmMarker)
		}
	}
}

// TestPilotPackFilesExist keeps pilotPackFiles from outliving a file.
func TestPilotPackFilesExist(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range pilotPackFiles {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Errorf("pilot pack file %s is gone (%v): drop it from pilotPackFiles", rel, err)
		}
	}
}

// TestVendorMarkerLines_Calibration is the red/green proof of the scanner. The red
// shapes are the ones the pack really carries (a table cell, a prose clause, a
// bare marker); the green shape is the same sentence once answered.
func TestVendorMarkerLines_Calibration(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []int
	}{
		{"table cell", "| Counsel | `[VENDOR TO CONFIRM: firm and contact]` | none |\n", []int{1}},
		{"bare marker", "ok\nFacilitator: Andrei `[VENDOR TO CONFIRM]`.\n", []int{2}},
		{"two on one line count once", "`[VENDOR TO CONFIRM: a]`, `[VENDOR TO CONFIRM: b]`\n", []int{1}},
		{"wrapped marker is seen on its first line", "x `[VENDOR TO CONFIRM: a;\nb]`\n", []int{1}},
		{"answered", "| Counsel | none engaged; asked in the first hour of a SEV1 | none |\n", nil},
		{"empty", "", nil},
	}
	for _, c := range cases {
		got := vendorMarkerLines(c.src)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: got %v, want %v", c.name, got, c.want)
			}
		}
	}
}
