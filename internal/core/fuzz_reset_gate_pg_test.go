package core

import (
	"fmt"
	"strings"
	"testing"

	"gorm.io/gorm"
)

// pgWorldTrace is what a reset gate compares besides the verdict: the row
// count of every table in db's current schema, and the largest id of every
// table with an integer id column (ids show whether sequences were put back). A
// difference in state the oracles happen not to look at still turns the gate
// red. The table list comes from the catalog, like the restore's.
func pgWorldTrace(t testing.TB, db *gorm.DB) string {
	t.Helper()
	var tables []struct {
		Name  string
		HasID bool
	}
	if err := db.Raw(`SELECT c.relname AS name, EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'id' AND NOT a.attisdropped AND a.atttypid IN ('int2'::regtype, 'int4'::regtype, 'int8'::regtype)) AS has_id
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') ORDER BY c.relname`).Scan(&tables).Error; err != nil {
		t.Fatalf("trace: list tables: %v", err)
	}
	parts := make([]string, 0, len(tables))
	for _, tb := range tables {
		maxID := "0"
		if tb.HasID {
			maxID = `coalesce(max(id), 0)`
		}
		parts = append(parts, fmt.Sprintf(`SELECT '%s' || '=' || count(*) || '/' || %s AS v FROM "%s"`, tb.Name, maxID, tb.Name))
	}
	var rows []string
	if err := db.Raw(strings.Join(parts, " UNION ALL ")).Scan(&rows).Error; err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- table names come from pg_catalog of the test's own schema, never fuzzer input
		t.Fatalf("trace: count rows: %v", err)
	}
	return strings.Join(rows, " ")
}

// resetGateDiffs returns the indexes where two verdict lists differ.
func resetGateDiffs(want, got []string) []int {
	var d []int
	for i := range want {
		if want[i] != got[i] {
			d = append(d, i)
		}
	}
	return d
}
