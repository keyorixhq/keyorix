package sqltenant

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// fake driver: records nothing itself; rows come from the canned result of a query.

type fakeResult struct {
	cols []string
	data [][]driver.Value
}

type fakeConnector struct {
	withCtx bool // the connection implements ExecerContext/QueryerContext
	rows    func(q string) *fakeResult
	checked *int
}

func (c *fakeConnector) Connect(context.Context) (driver.Conn, error) {
	base := &fakeConn{rows: c.rows, checked: c.checked}
	if c.withCtx {
		return &fakeCtxConn{fakeConn: base}, nil
	}
	return base, nil
}
func (c *fakeConnector) Driver() driver.Driver { return fakeDriver{c} }

type fakeDriver struct{ c *fakeConnector }

func (d fakeDriver) Open(string) (driver.Conn, error) { return d.c.Connect(context.Background()) }

type fakeConn struct {
	rows    func(string) *fakeResult
	checked *int
}

func (c *fakeConn) Prepare(q string) (driver.Stmt, error) { return &fakeStmt{c: c, q: q}, nil }
func (c *fakeConn) Close() error                          { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)             { return nil, io.ErrUnexpectedEOF }
func (c *fakeConn) CheckNamedValue(nv *driver.NamedValue) error {
	if c.checked != nil {
		*c.checked++
	}
	return driver.ErrSkip
}

type fakeCtxConn struct{ *fakeConn }

func (c *fakeCtxConn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

func (c *fakeCtxConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	return c.result(q), nil
}

func (c *fakeConn) result(q string) driver.Rows {
	r := &fakeResult{}
	if c.rows != nil {
		if got := c.rows(q); got != nil {
			r = got
		}
	}
	return &fakeRows{res: r}
}

type fakeStmt struct {
	c *fakeConn
	q string
}

func (s *fakeStmt) Close() error  { return nil }
func (s *fakeStmt) NumInput() int { return -1 }
func (s *fakeStmt) Exec([]driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}
func (s *fakeStmt) Query([]driver.Value) (driver.Rows, error) { return s.c.result(s.q), nil }

type fakeRows struct {
	res *fakeResult
	i   int
}

func (r *fakeRows) Columns() []string { return r.res.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i >= len(r.res.data) {
		return io.EOF
	}
	copy(dest, r.res.data[r.i])
	r.i++
	return nil
}

// both connection shapes must give identical counts: a statement is observed once
// whether database/sql runs it through ExecContext/QueryContext or falls back to Prepare.
func forBothShapes(t *testing.T, o func() *Oracle, rows func(string) *fakeResult, fn func(t *testing.T, db *sql.DB, o *Oracle)) {
	t.Helper()
	for _, withCtx := range []bool{false, true} {
		name := "prepare-path"
		if withCtx {
			name = "context-path"
		}
		t.Run(name, func(t *testing.T) {
			oracle := o()
			db := sql.OpenDB(WrapConnectorWith(&fakeConnector{withCtx: withCtx, rows: rows}, oracle))
			defer func() { _ = db.Close() }()
			fn(t, db, oracle)
		})
	}
}

func newTestOracle(allow ...AllowRule) func() *Oracle {
	return func() *Oracle { return NewOracle(testSchema(), allow...) }
}

func drain(t *testing.T, rows *sql.Rows) {
	t.Helper()
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var a, b any
		cols, _ := rows.Columns()
		dest := make([]any, len(cols))
		for i := range dest {
			dest[i] = new(any)
		}
		_ = a
		_ = b
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func hitCount(r Report, typ HitType) int64 {
	var n int64
	for _, h := range r.Hits {
		if h.Type == typ {
			n += h.Count
		}
	}
	return n
}

func TestStatementWithoutTenantPredicateIsAHit(t *testing.T) {
	forBothShapes(t, newTestOracle(), nil, func(t *testing.T, db *sql.DB, o *Oracle) {
		ctx := context.Background()
		drain(t, mustQuery(t, db, ctx, "SELECT * FROM secret_nodes WHERE project_id = ? AND id = ?", 1, 2)) // clean
		drain(t, mustQuery(t, db, ctx, "SELECT * FROM secret_nodes WHERE id = ?", 2))                       // hit
		mustExec(t, db, ctx, "UPDATE secret_nodes SET name = ? WHERE id = ?", "x", 2)                       // hit
		mustExec(t, db, ctx, "DELETE FROM environments WHERE project_id = ?", 1)                            // clean
		mustExec(t, db, ctx, "DELETE FROM environments")                                                    // hit
		drain(t, mustQuery(t, db, ctx, "SELECT * FROM users WHERE id = ?", 2))                              // global table

		r := o.Report()
		if r.Statements != 6 {
			t.Fatalf("Statements = %d, want 6 (each statement observed exactly once)", r.Statements)
		}
		if got := hitCount(r, HitNoPredicate); got != 3 {
			t.Fatalf("no-predicate hits = %d, want 3: %+v", got, r.Hits)
		}
		if r.Judged != 5 || r.Untouched != 1 || r.Unknown != 0 {
			t.Fatalf("judged/untouched/unknown = %d/%d/%d, want 5/1/0", r.Judged, r.Untouched, r.Unknown)
		}
	})
}

func TestAllowListExcusesAShapeWithAReason(t *testing.T) {
	allow := AllowRule{Table: "secret_nodes", Kind: KindSelect, WhereCols: []string{"id"}, Reason: "primary-key lookup; ownership is decided in core before the call"}
	forBothShapes(t, newTestOracle(allow), nil, func(t *testing.T, db *sql.DB, o *Oracle) {
		ctx := context.Background()
		drain(t, mustQuery(t, db, ctx, "SELECT * FROM secret_nodes WHERE id = ?", 2))
		drain(t, mustQuery(t, db, ctx, "SELECT * FROM secret_nodes WHERE name = ?", "n")) // other shape: still a hit
		r := o.Report()
		if got := r.Allowed[allow.shape()]; got != 1 {
			t.Fatalf("allowed count = %d, want 1: %+v", got, r.Allowed)
		}
		if got := hitCount(r, HitNoPredicate); got != 1 {
			t.Fatalf("hits = %d, want 1 (only the shape that is not allow-listed): %+v", got, r.Hits)
		}
	})
}

func TestAllowRuleWithoutReasonPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("an allow-list rule without a reason was accepted")
		}
	}()
	NewOracle(testSchema(), AllowRule{Table: "secret_nodes", Kind: KindSelect})
}

func TestInsertTenantMustBeTheCallers(t *testing.T) {
	forBothShapes(t, newTestOracle(), nil, func(t *testing.T, db *sql.DB, o *Oracle) {
		const ins = "INSERT INTO secret_nodes (name, project_id) VALUES (?, ?)"
		mine := WithCaller(context.Background(), Caller{Tenants: []int64{1}})
		mustExec(t, db, mine, ins, "a", int64(1))                                                     // own tenant
		mustExec(t, db, mine, ins, "b", int64(2))                                                     // other tenant: hit
		mustExec(t, db, mine, ins, "c", int64(0))                                                     // platform sentinel: not judged as a hit
		mustExec(t, db, WithCaller(context.Background(), Caller{Platform: true}), ins, "d", int64(9)) // platform caller
		mustExec(t, db, context.Background(), ins, "e", int64(2))                                     // no caller: counted, not judged

		r := o.Report()
		if got := hitCount(r, HitInsert); got != 1 {
			t.Fatalf("insert hits = %d, want 1: %+v", got, r.Hits)
		}
		if r.InsertsJudged != 4 || r.InsertsNoCall != 1 {
			t.Fatalf("inserts judged/no-caller = %d/%d, want 4/1", r.InsertsJudged, r.InsertsNoCall)
		}
	})
}

func TestReturnedRowsMustBelongToTheCaller(t *testing.T) {
	rows := func(string) *fakeResult {
		return &fakeResult{cols: []string{"id", "project_id"}, data: [][]driver.Value{
			{int64(10), int64(1)}, {int64(11), int64(2)}, {int64(12), nil}, {int64(13), int64(0)},
		}}
	}
	const q = "SELECT id, project_id FROM secret_nodes WHERE project_id IN (?, ?)"
	forBothShapes(t, newTestOracle(), rows, func(t *testing.T, db *sql.DB, o *Oracle) {
		drain(t, mustQuery(t, db, WithCaller(context.Background(), Caller{Tenants: []int64{1}}), q, 1, 2))
		r := o.Report()
		if got := hitCount(r, HitRow); got != 1 {
			t.Fatalf("row hits = %d, want 1 (the tenant-2 row): %+v", got, r.Hits)
		}
		if r.RowsOnTenant != 4 || r.RowsJudged != 2 || r.RowsSentinel != 2 || r.RowsNoCaller != 0 {
			t.Fatalf("rows on-tenant/judged/sentinel/no-caller = %d/%d/%d/%d, want 4/2/2/0", r.RowsOnTenant, r.RowsJudged, r.RowsSentinel, r.RowsNoCaller)
		}
	})
	forBothShapes(t, newTestOracle(), rows, func(t *testing.T, db *sql.DB, o *Oracle) {
		drain(t, mustQuery(t, db, context.Background(), q, 1, 2))
		r := o.Report()
		if hitCount(r, HitRow) != 0 || r.RowsNoCaller != 4 || r.RowsJudged != 0 {
			t.Fatalf("without a caller no row may be judged: %+v", r)
		}
	})
}

func TestUndecidableStatementsAreCountedNeverFailed(t *testing.T) {
	forBothShapes(t, newTestOracle(), nil, func(t *testing.T, db *sql.DB, o *Oracle) {
		ctx := WithCaller(context.Background(), Caller{Tenants: []int64{1}})
		for _, q := range []string{
			"SELECT s.* FROM secret_nodes s JOIN users u ON u.id = s.owner_id WHERE u.id = ?",
			"SELECT * FROM secret_nodes WHERE id IN (SELECT secret_node_id FROM secret_tags WHERE tag_id = ?)",
			"WITH x AS (SELECT id FROM secret_nodes WHERE id = ?) SELECT * FROM x",
			"SELECT * FROM secret_nodes WHERE project_id = ? OR is_shared = 1",
		} {
			drain(t, mustQuery(t, db, ctx, q, 1))
		}
		r := o.Report()
		if len(r.Hits) != 0 {
			t.Fatalf("an undecidable statement produced a hit: %+v", r.Hits)
		}
		if r.Unknown != 4 {
			t.Fatalf("Unknown = %d, want 4: %+v", r.Unknown, r.UnknownByWhy)
		}
		for _, why := range []string{"join", "subselect", "cte", "or-with-tenant-column"} {
			if r.UnknownByWhy[why] != 1 {
				t.Fatalf("UnknownByWhy[%q] = %d, want 1: %+v", why, r.UnknownByWhy[why], r.UnknownByWhy)
			}
		}
	})
}

func TestWrapperForwardsArgumentChecking(t *testing.T) {
	var checked int
	oracle := NewOracle(testSchema())
	db := sql.OpenDB(WrapConnectorWith(&fakeConnector{checked: &checked}, oracle))
	defer func() { _ = db.Close() }()
	mustExec(t, db, context.Background(), "UPDATE users SET name = ? WHERE id = ?", "a", 1)
	if checked != 2 {
		t.Fatalf("inner CheckNamedValue calls = %d, want 2: the wrapper must not change how arguments are converted", checked)
	}
}

func TestReportHoldsShapesNotLiterals(t *testing.T) {
	o := NewOracle(testSchema())
	db := sql.OpenDB(WrapConnectorWith(&fakeConnector{}, o))
	defer func() { _ = db.Close() }()
	mustExec(t, db, context.Background(), "UPDATE secret_nodes SET name = 'hunter2' WHERE id = 4242")
	b, err := json.Marshal(o.Report())
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"hunter2", "4242"} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("report contains the inlined literal %q: %s", leak, b)
		}
	}
	if !strings.Contains(string(b), HitNoPredicate.s()) {
		t.Fatalf("expected a no-predicate hit in the report: %s", b)
	}
}

func (h HitType) s() string { return string(h) }

func mustQuery(t *testing.T, db *sql.DB, ctx context.Context, q string, args ...any) *sql.Rows {
	t.Helper()
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return rows
}

func mustExec(t *testing.T, db *sql.DB, ctx context.Context, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

type imageConn struct {
	*fakeConn
	loaded *[]byte
}

func (c imageConn) Deserialize(b []byte) error { *c.loaded = append([]byte(nil), b...); return nil }

type imageConnector struct {
	fakeConnector
	loaded *[]byte
}

func (c *imageConnector) Connect(ctx context.Context) (driver.Conn, error) {
	return imageConn{fakeConn: &fakeConn{}, loaded: c.loaded}, nil
}

// TestRawConnectionStillDeserializes: sql.Conn.Raw hands out the wrapper, and
// fuzzworld.OpenSQLiteFromImage asserts Deserialize on it.
func TestRawConnectionStillDeserializes(t *testing.T) {
	var loaded []byte
	db := sql.OpenDB(WrapConnectorWith(&imageConnector{loaded: &loaded}, NewOracle(testSchema())))
	defer func() { _ = db.Close() }()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	err = conn.Raw(func(dc any) error {
		l, ok := dc.(interface{ Deserialize([]byte) error })
		if !ok {
			t.Fatalf("%T has no Deserialize", dc)
		}
		return l.Deserialize([]byte("image"))
	})
	if err != nil || string(loaded) != "image" {
		t.Fatalf("err=%v loaded=%q", err, loaded)
	}
}
