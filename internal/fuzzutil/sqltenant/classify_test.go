package sqltenant

import (
	"reflect"
	"strings"
	"testing"
)

func testSchema() *Schema {
	return &Schema{
		Tenant: map[string]string{"secret_nodes": "project_id", "environments": "project_id"},
		Global: []string{"users", "roles"},
	}
}

// TestClassify plants one statement per class. The planted statements are the
// calibration of the oracle: each class must be recognised, and each ambiguous shape
// must come out as Unknown (counted, never a hit).
func TestClassify(t *testing.T) {
	type want struct {
		verdict Verdict
		kind    Kind
		noPred  bool
		cols    []string
		why     string
	}
	cases := []struct {
		name string
		sql  string
		want want
	}{
		// Judged, predicate present.
		{"select sqlite predicate", "SELECT * FROM `secret_nodes` WHERE project_id = ? AND id = ?", want{Judged, KindSelect, false, []string{"id", "project_id"}, ""}},
		{"select pg qualified quoted", `SELECT "secret_nodes"."id" FROM "secret_nodes" WHERE "secret_nodes"."project_id" = $1 AND name = $2 LIMIT 1`, want{Judged, KindSelect, false, []string{"name", "project_id"}, ""}},
		{"select in list", "SELECT id FROM secret_nodes WHERE project_id IN (?, ?)", want{Judged, KindSelect, false, []string{"project_id"}, ""}},
		{"select alias", "SELECT s.id FROM secret_nodes AS s WHERE s.project_id = ? ORDER BY s.id", want{Judged, KindSelect, false, []string{"project_id"}, ""}},
		{"update with predicate", "UPDATE secret_nodes SET name = ? WHERE project_id = ? AND id = ?", want{Judged, KindUpdate, false, []string{"id", "project_id"}, ""}},
		{"delete with predicate", "DELETE FROM environments WHERE project_id = $1", want{Judged, KindDelete, false, []string{"project_id"}, ""}},

		// Judged, no tenant predicate: the clear violations.
		{"select by id only", "SELECT * FROM secret_nodes WHERE id = ?", want{Judged, KindSelect, true, []string{"id"}, ""}},
		{"select without where", "SELECT * FROM secret_nodes", want{Judged, KindSelect, true, nil, ""}},
		{"update by id only", "UPDATE secret_nodes SET name = ? WHERE id = ?", want{Judged, KindUpdate, true, []string{"id"}, ""}},
		{"delete without where", "DELETE FROM environments", want{Judged, KindDelete, true, nil, ""}},
		{"or without tenant column", "SELECT * FROM secret_nodes WHERE id = ? OR name = ?", want{Judged, KindSelect, true, []string{"id", "name"}, ""}},
		{"comment is not a predicate", "SELECT * FROM secret_nodes /* WHERE project_id = ? */ WHERE id = ?", want{Judged, KindSelect, true, []string{"id"}, ""}},
		{"string literal is not a predicate", "SELECT * FROM secret_nodes WHERE name = 'project_id = 1'", want{Judged, KindSelect, true, []string{"name"}, ""}},
		{"tenant column only in select list", "SELECT project_id FROM secret_nodes WHERE id = ?", want{Judged, KindSelect, true, []string{"id"}, ""}},

		// Unknown: shapes the classifier will not guess at.
		{"join", "SELECT s.* FROM secret_nodes s JOIN users u ON u.id = s.owner_id WHERE u.id = ?", want{Unknown, KindSelect, false, nil, "join"}},
		{"subselect in where", "SELECT * FROM secret_nodes WHERE id IN (SELECT secret_node_id FROM secret_tags WHERE tag_id = ?)", want{Unknown, KindSelect, false, nil, "subselect"}},
		{"cte", "WITH x AS (SELECT id FROM secret_nodes WHERE id = ?) SELECT * FROM x", want{Unknown, KindWith, false, nil, "cte"}},
		{"union", "SELECT id FROM secret_nodes WHERE project_id = ? UNION SELECT id FROM environments WHERE project_id = ?", want{Unknown, KindSelect, false, nil, "set-operation"}},
		{"comma join", "SELECT * FROM secret_nodes s, users u WHERE s.owner_id = u.id", want{Unknown, KindSelect, false, nil, "comma-join"}},
		{"or with tenant column", "SELECT * FROM secret_nodes WHERE project_id = ? OR is_shared = 1", want{Unknown, KindSelect, false, nil, "or-with-tenant-column"}},
		{"tenant column in a group", "SELECT * FROM secret_nodes WHERE (project_id = ? OR is_shared = 1) AND id = ?", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"tenant column in a range comparison", "SELECT * FROM secret_nodes WHERE project_id > 3", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"tenant column compared to another column", "SELECT * FROM secret_nodes WHERE project_id = parent_id", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"negated tenant predicate", "SELECT * FROM secret_nodes WHERE NOT project_id = ?", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"negated qualified tenant predicate", "SELECT * FROM secret_nodes WHERE NOT secret_nodes.project_id = ? AND id = ?", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"tenant predicate inside case", "SELECT * FROM secret_nodes WHERE CASE WHEN project_id = ? THEN 1 ELSE 1 END = 1", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"tenant predicate is not null", "SELECT * FROM secret_nodes WHERE project_id = ? IS NOT NULL", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"tenant in list negated", "SELECT * FROM secret_nodes WHERE project_id NOT IN (?)", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"tenant in list then arithmetic", "SELECT * FROM secret_nodes WHERE project_id = ? + 1", want{Unknown, KindSelect, false, nil, "tenant-column-in-compound-predicate"}},
		{"tenant after and, qualified", "SELECT * FROM secret_nodes WHERE id = ? AND secret_nodes.project_id = ?", want{Judged, KindSelect, false, []string{"id", "project_id"}, ""}},
		{"update with subselect", "UPDATE secret_nodes SET name = (SELECT name FROM users WHERE id = ?) WHERE id = ?", want{Unknown, KindUpdate, false, nil, "subselect"}},
		{"insert select", "INSERT INTO secret_nodes (name, project_id) SELECT name, project_id FROM environments", want{Unknown, KindInsert, false, nil, "subselect"}},
		{"insert without column list", "INSERT INTO secret_nodes VALUES (?, ?)", want{Unknown, KindInsert, false, nil, "insert-without-column-list"}},

		// Untouched.
		{"global table", "SELECT * FROM users WHERE id = ?", want{Untouched, KindSelect, false, nil, ""}},
		{"table name only in a string", "SELECT * FROM users WHERE name = 'secret_nodes'", want{Untouched, KindSelect, false, nil, ""}},
		{"ddl", "CREATE TABLE secret_nodes (id integer)", want{Untouched, KindOther, false, nil, ""}},
		{"pragma", "PRAGMA foreign_keys = ON", want{Untouched, KindOther, false, nil, ""}},
		{"transaction control", "BEGIN", want{Untouched, KindOther, false, nil, ""}},
		{"empty", "  -- nothing\n", want{Untouched, KindOther, false, nil, ""}},
	}
	sc := testSchema()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Classify(c.sql, sc)
			if got.Verdict != c.want.verdict || got.Kind != c.want.kind {
				t.Fatalf("verdict/kind = %v/%v (why %q), want %v/%v\n  sql: %s", got.Verdict, got.Kind, got.Why, c.want.verdict, c.want.kind, c.sql)
			}
			if got.Verdict == Unknown && got.Why != c.want.why {
				t.Fatalf("why = %q, want %q\n  sql: %s", got.Why, c.want.why, c.sql)
			}
			if got.Verdict == Judged {
				if got.NoPredicate != c.want.noPred {
					t.Fatalf("NoPredicate = %v, want %v\n  sql: %s", got.NoPredicate, c.want.noPred, c.sql)
				}
				if got.Kind != KindInsert && !reflect.DeepEqual(got.WhereCols, c.want.cols) {
					t.Fatalf("WhereCols = %v, want %v\n  sql: %s", got.WhereCols, c.want.cols, c.sql)
				}
			}
		})
	}
}

func TestClassifyInsertTenantValues(t *testing.T) {
	sc := testSchema()
	cases := []struct {
		name string
		sql  string
		want []TenantValue
	}{
		{"sqlite param", "INSERT INTO secret_nodes (name, project_id, owner_id) VALUES (?, ?, ?)", []TenantValue{{Param: 2}}},
		{"pg params", `INSERT INTO "secret_nodes" ("owner_id","project_id") VALUES ($2,$1) RETURNING "id"`, []TenantValue{{Param: 1}}},
		{"two rows", "INSERT INTO secret_nodes (project_id, name) VALUES (?, ?), (?, ?)", []TenantValue{{Param: 1}, {Param: 3}}},
		{"literal", "INSERT INTO secret_nodes (name, project_id) VALUES ('a', 7)", []TenantValue{{Literal: "7"}}},
		{"expression is not judged", "INSERT INTO secret_nodes (name, project_id) VALUES (?, COALESCE(?, 0))", []TenantValue{{Complex: true}}},
		{"default is not judged", "INSERT INTO secret_nodes (name, project_id) VALUES (?, DEFAULT)", []TenantValue{{Complex: true}}},
		{"column not listed", "INSERT INTO secret_nodes (name) VALUES (?)", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Classify(c.sql, sc)
			if got.Verdict != Judged || got.Kind != KindInsert {
				t.Fatalf("verdict/kind = %v/%v (%s), want Judged/INSERT", got.Verdict, got.Kind, got.Why)
			}
			if !reflect.DeepEqual(got.InsertRows, c.want) {
				t.Fatalf("InsertRows = %+v, want %+v", got.InsertRows, c.want)
			}
		})
	}
}

func TestNormalizeDropsLiterals(t *testing.T) {
	got := Normalize("SELECT * FROM Secret_Nodes WHERE name = 'hunter2' AND id = 42 AND x = ?")
	if strings.Contains(got, "hunter2") || strings.Contains(got, "42") {
		t.Fatalf("literal survived Normalize: %q", got)
	}
	if want := "select * from secret_nodes where name = ? and id = ? and x = ?"; got != want {
		t.Fatalf("Normalize = %q, want %q", got, want)
	}
}
