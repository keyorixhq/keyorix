package cmd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

// TestAuditExportHostileCSVParseOnSuccessNotMasked: a CSV that does not parse after a
// SUCCESSFUL export is corrupted evidence with exit 0; no Known entry of
// FuzzAuditExportHostileServer (in particular EAUD1-csv-partial-row-on-failure, which is
// about failed exports) may suppress it.
func TestAuditExportHostileCSVParseOnSuccessNotMasked(t *testing.T) {
	t.Setenv("KX_HOSTILE_ALLOW", "")
	sc := aeScenario{csv: true}
	h := hostile.New(hostile.Config{Known: aeKnown(sc), RequestCeiling: 1})
	defer h.Close()
	r := &aeRun{h: h, sc: sc, out: &aeFailWriter{budget: -1}}
	r.judgeOutput("\"id,a\n", nil, true)
	var reported []string
	h.Finish(func(format string, args ...any) { reported = append(reported, fmt.Sprintf(format, args...)) })
	if !strings.Contains(strings.Join(reported, "\n"), "O5/event-dropped: the CSV does not parse") {
		t.Fatalf("an unparseable CSV after a successful export was not reported as an unsuppressed O5/event-dropped; violations %v, reported %v", h.Violations(), reported)
	}
}
