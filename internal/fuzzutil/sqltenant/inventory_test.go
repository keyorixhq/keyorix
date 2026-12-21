package sqltenant

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

var inventoryRow = regexp.MustCompile("^\\| `([a-z0-9_]+)` \\| (tenant|indirect|global) \\| (.+) \\|$")

// TestInventoryMatchesModels keeps docs/fuzzing/sql-tenant-oracle.md honest: its
// table is compared with the schema derived from the GORM models, so a model that
// gains or loses project_id, or a new table, fails here until the doc says so.
func TestInventoryMatchesModels(t *testing.T) {
	sc, err := DeriveSchema(models.AllTestModels())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../../docs/fuzzing/sql-tenant-oracle.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	begin, end := strings.Index(doc, "<!-- INVENTORY:BEGIN -->"), strings.Index(doc, "<!-- INVENTORY:END -->")
	if begin < 0 || end < begin {
		t.Fatal("inventory markers missing from the doc")
	}

	got := map[string]string{}
	for _, line := range strings.Split(doc[begin:end], "\n") {
		m := inventoryRow.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if _, dup := got[m[1]]; dup {
			t.Errorf("table %s listed twice", m[1])
		}
		if strings.TrimSpace(m[3]) == "" {
			t.Errorf("table %s has no reason", m[1])
		}
		got[m[1]] = m[2]
	}

	want := map[string]string{}
	for tb := range sc.Tenant {
		want[tb] = "tenant"
	}
	for _, tb := range sc.Global {
		want[tb] = "global"
		if _, ok := sc.Indirect[tb]; ok {
			want[tb] = "indirect"
		}
	}
	var diffs []string
	for tb, class := range want {
		if got[tb] != class {
			diffs = append(diffs, tb+": doc says "+orMissing(got[tb])+", models say "+class)
		}
	}
	for tb := range got {
		if _, ok := want[tb]; !ok {
			diffs = append(diffs, tb+": in the doc, not in the models")
		}
	}
	sort.Strings(diffs)
	if len(diffs) > 0 {
		t.Fatalf("docs/fuzzing/sql-tenant-oracle.md is out of date:\n  %s", strings.Join(diffs, "\n  "))
	}
	if len(sc.Tenant) == 0 {
		t.Fatal("no tenant table derived: the oracle would judge nothing")
	}
}

func orMissing(s string) string {
	if s == "" {
		return "nothing"
	}
	return s
}
