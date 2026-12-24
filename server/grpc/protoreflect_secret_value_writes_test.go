package grpc_test

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	grpcservices "github.com/keyorixhq/keyorix/server/grpc/services"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// newPRWorldForTest is buildPRWorld for a plain test: the same schema, triggers,
// principals and canary secret the protoreflect fuzzer runs against.
func newPRWorldForTest(t *testing.T) *prWorld {
	t.Helper()
	w := buildPRWorld(t)
	t.Cleanup(func() {
		w.close()
		i18n.ResetForTesting()
	})
	w.resetPrincipalGrants(t, context.Background())
	return w
}

func prCanaryID(t *testing.T, db *sql.DB) uint32 {
	t.Helper()
	var id uint32
	if err := db.QueryRow("SELECT id FROM secret_nodes WHERE name = 'prfuzz-canary'").Scan(&id); err != nil {
		t.Fatalf("canary id: %v", err)
	}
	return id
}

// secretNodeRow reads every column of one secret_nodes row by name.
func secretNodeRow(t *testing.T, db *sql.DB, id uint32) map[string]any {
	t.Helper()
	rows, err := db.Query("SELECT * FROM secret_nodes WHERE id = ?", id)
	if err != nil {
		t.Fatalf("read secret_nodes row %d: %v", id, err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatalf("secret_nodes columns: %v", err)
	}
	if !rows.Next() {
		t.Fatalf("secret_nodes row %d not found", id)
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		t.Fatalf("scan secret_nodes row %d: %v", id, err)
	}
	out := make(map[string]any, len(cols))
	for i, c := range cols {
		out[c] = vals[i]
	}
	return out
}

func asInt64(t *testing.T, v any) int64 {
	t.Helper()
	n, ok := v.(int64)
	if !ok {
		t.Fatalf("expected an integer column value, got %T (%v)", v, v)
	}
	return n
}

func withBearer(tok string) context.Context {
	return metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+tok))
}

func drainPRBackground() {
	core.DrainBackgroundGoroutines()
	grpcservices.DrainBackgroundGoroutines()
}

// TestGetSecretValue_MaxReadsReadByReadOnlyChangesOnlyReadCount is the
// protoreflect fuzzer's read-only GetSecretValue case on a secret an admin gave
// a read limit, run deterministically on the fuzzer's own world: the read
// succeeds, the only caller-visible column it changes on secret_nodes is
// read_count (by exactly one; cache_epoch is the metadata cache's trigger-raised
// stamp), and the write oracle reports nothing unexplained. A zero-grant caller
// is refused and leaves the row untouched.
func TestGetSecretValue_MaxReadsReadByReadOnlyChangesOnlyReadCount(t *testing.T) {
	w := newPRWorldForTest(t)
	client := pb.NewSecretServiceClient(w.conn)
	id := prCanaryID(t, w.db)

	if _, err := client.UpdateSecret(withBearer(w.adminTok), &pb.UpdateSecretRequest{Id: id, MaxReads: proto.Int32(5)}); err != nil {
		t.Fatalf("admin sets max_reads on the canary: %v", err)
	}
	drainPRBackground()

	rowBefore := secretNodeRow(t, w.db, id)
	before := snapshotDB(t, w.db)
	got, err := client.GetSecretValue(withBearer(w.readOnlyTok), &pb.GetSecretRequest{Id: id})
	drainPRBackground()
	after := snapshotDB(t, w.db)
	rowAfter := secretNodeRow(t, w.db, id)

	if err != nil {
		t.Fatalf("read-only GetSecretValue on a max_reads secret: %v", err)
	}
	if got.GetValue() != prCanaryValue {
		t.Fatalf("read-only GetSecretValue returned %q, want the canary value", got.GetValue())
	}
	if diffs := before.unexplainedWrites(after, "read-only"); len(diffs) > 0 {
		t.Fatalf("read-only GetSecretValue left writes the oracle cannot explain: %s", formatTableDeltas(diffs))
	}
	if b, a := asInt64(t, rowBefore["read_count"]), asInt64(t, rowAfter["read_count"]); a != b+1 {
		t.Fatalf("read_count went %d -> %d, want +1 (the max_reads accounting of one value read)", b, a)
	}
	for col, b := range rowBefore {
		if col == "read_count" || slices.Contains(triggerMaintainedColumns["secret_nodes"], col) {
			continue
		}
		if a := rowAfter[col]; !reflect.DeepEqual(a, b) {
			t.Errorf("secret_nodes.%s changed %v -> %v on a read-only value read; only read_count may change", col, b, a)
		}
	}

	zeroBefore := snapshotDB(t, w.db)
	_, zerr := client.GetSecretValue(withBearer(w.zeroGrantTok), &pb.GetSecretRequest{Id: id})
	drainPRBackground()
	zeroAfter := snapshotDB(t, w.db)
	if status.Code(zerr) != codes.PermissionDenied {
		t.Fatalf("zero-grant GetSecretValue: got %v, want PermissionDenied", zerr)
	}
	if diffs := zeroBefore.unexplainedWrites(zeroAfter, "zero-grant"); len(diffs) > 0 {
		t.Fatalf("refused zero-grant GetSecretValue still wrote: %s", formatTableDeltas(diffs))
	}
	if b, a := asInt64(t, rowAfter["read_count"]), asInt64(t, secretNodeRow(t, w.db, id)["read_count"]); a != b {
		t.Fatalf("refused zero-grant GetSecretValue moved read_count %d -> %d", b, a)
	}
}

// TestPRWorldColumnScopedExemptionsHoldOnRealSchema checks every column-scoped
// entry of bestEffortSideEffectTables against the REAL schema the fuzzer runs on
// (product triggers included), not a hand-made table: an UPDATE of only the
// exempt columns is not counted for a principal the entry covers. A product
// trigger that rewrites another column of the row after such an UPDATE (the
// secret_nodes cache_epoch trigger did, until it was declared in
// triggerMaintainedColumns) fails here. It also checks that every
// triggerMaintainedColumns entry names a real column, and that the oracle still
// counts an exempt-column UPDATE that also changes a caller-set column, and one
// made by a principal the entry does not cover.
func TestPRWorldColumnScopedExemptionsHoldOnRealSchema(t *testing.T) {
	w := newPRWorldForTest(t)

	for table, cols := range triggerMaintainedColumns {
		have := tableColumns(t, w.db, table)
		for _, c := range cols {
			if !slices.Contains(have, c) {
				t.Errorf("triggerMaintainedColumns[%q] names %q, which the real schema does not have (columns: %v)", table, c, have)
			}
		}
	}

	checked := 0
	for _, e := range bestEffortSideEffectTables {
		if len(e.onlyColumns) == 0 {
			continue
		}
		principal := "read-only"
		if len(e.principals) > 0 {
			principal = e.principals[0]
		}
		var rowid int64
		if err := w.db.QueryRow("SELECT rowid FROM " + e.table + " LIMIT 1").Scan(&rowid); err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- e.table is a fixed literal from bestEffortSideEffectTables
			t.Fatalf("%s: the fuzz world has no row to update: %v", e.table, err)
		}
		before := snapshotDB(t, w.db)
		if _, err := w.db.Exec("UPDATE "+e.table+" SET "+bumpExpr(t, w.db, e.table, e.onlyColumns)+" WHERE rowid = ?", rowid); err != nil { // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- table and column names come from bestEffortSideEffectTables and PRAGMA table_info
			t.Fatalf("%s: update of %v: %v", e.table, e.onlyColumns, err)
		}
		after := snapshotDB(t, w.db)
		if d := after.n[counterKey(e.table, "UPDATE")] - before.n[counterKey(e.table, "UPDATE")]; d != 0 {
			t.Errorf("%s: an UPDATE of only %v counted %d non-exempt UPDATE(s) on the real schema; a product trigger rewrites another column -- declare it in triggerMaintainedColumns if it is derived, otherwise the exemption is wrong", e.table, e.onlyColumns, d)
		}
		if diffs := before.unexplainedWrites(after, principal); len(diffs) > 0 {
			t.Errorf("%s: an UPDATE of only %v is unexplained for %s on the real schema: %s", e.table, e.onlyColumns, principal, formatTableDeltas(diffs))
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no column-scoped exemption was checked; bestEffortSideEffectTables has none or the loop is broken")
	}

	id := prCanaryID(t, w.db)
	before := snapshotDB(t, w.db)
	if _, err := w.db.Exec("UPDATE secret_nodes SET read_count = read_count + 1, description = 'changed' WHERE id = ?", id); err != nil {
		t.Fatalf("read_count + description update: %v", err)
	}
	after := snapshotDB(t, w.db)
	if diffs := before.unexplainedWrites(after, "read-only"); len(diffs) != 1 || diffs[0].table != "secret_nodes" || diffs[0].n != 1 {
		t.Fatalf("expected exactly {secret_nodes, 1} for a read_count + description UPDATE on the real schema, got %v -- ignoring cache_epoch must not hide a caller-set column", diffs)
	}

	before = snapshotDB(t, w.db)
	if _, err := w.db.Exec("UPDATE secret_nodes SET read_count = read_count + 1 WHERE id = ?", id); err != nil {
		t.Fatalf("read_count update: %v", err)
	}
	after = snapshotDB(t, w.db)
	if diffs := before.unexplainedWrites(after, "zero-grant"); len(diffs) == 0 {
		t.Fatal("a read_count-only UPDATE on the real schema is exempt for zero-grant; the read_count exemption must stay scoped to principals that may read")
	}
}

// bumpExpr is a SET list that changes every listed column of table: an integer
// column is incremented, any other gets a fixed timestamp.
func bumpExpr(t *testing.T, db *sql.DB, table string, cols []string) string {
	t.Helper()
	types := map[string]string{}
	rows, err := db.Query("SELECT name, type FROM pragma_table_info(?)", table)
	if err != nil {
		t.Fatalf("pragma_table_info(%s): %v", table, err)
	}
	for rows.Next() {
		var n, ty string
		if err := rows.Scan(&n, &ty); err != nil {
			t.Fatalf("scan pragma_table_info(%s): %v", table, err)
		}
		types[n] = strings.ToUpper(ty)
	}
	_ = rows.Close()
	sets := make([]string, 0, len(cols))
	for _, c := range cols {
		ty, ok := types[c]
		if !ok {
			t.Fatalf("%s has no column %q (columns: %v)", table, c, slices.Sorted(maps.Keys(types)))
		}
		if strings.Contains(ty, "INT") {
			sets = append(sets, fmt.Sprintf(`"%s" = COALESCE("%s", 0) + 1`, c, c))
		} else {
			sets = append(sets, fmt.Sprintf(`"%s" = '2031-01-01 00:00:00'`, c))
		}
	}
	return strings.Join(sets, ", ")
}
