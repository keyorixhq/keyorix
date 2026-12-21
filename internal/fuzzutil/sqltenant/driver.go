package sqltenant

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"reflect"
)

// WrapDriver returns d with every connection observed by o. The wrapper forwards
// every optional database/sql/driver interface the inner connection implements, so
// the wrapped driver behaves like the inner one (argument conversion included).
func WrapDriver(d driver.Driver, o *Oracle) driver.Driver { return &wDriver{inner: d, o: o} }

// WrapConnectorWith returns c with every connection observed by o.
func WrapConnectorWith(c driver.Connector, o *Oracle) driver.Connector {
	return &wConnector{inner: c, o: o}
}

type wDriver struct {
	inner driver.Driver
	o     *Oracle
}

func (d *wDriver) Open(name string) (driver.Conn, error) {
	c, err := d.inner.Open(name)
	if err != nil {
		return nil, err
	}
	d.o.connOpened()
	return &wConn{inner: c, o: d.o}, nil
}

type wConnector struct {
	inner driver.Connector
	o     *Oracle
}

func (c *wConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	c.o.connOpened()
	return &wConn{inner: conn, o: c.o}, nil
}

func (c *wConnector) Driver() driver.Driver { return &wDriver{inner: c.inner.Driver(), o: c.o} }

type wConn struct {
	inner driver.Conn
	o     *Oracle
}

func (c *wConn) Prepare(q string) (driver.Stmt, error) {
	s, err := c.inner.Prepare(q)
	if err != nil {
		return nil, err
	}
	return &wStmt{inner: s, o: c.o, q: q}, nil
}

func (c *wConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	if p, ok := c.inner.(driver.ConnPrepareContext); ok {
		s, err := p.PrepareContext(ctx, q)
		if err != nil {
			return nil, err
		}
		return &wStmt{inner: s, o: c.o, q: q}, nil
	}
	return c.Prepare(q)
}

func (c *wConn) Close() error { return c.inner.Close() }

//nolint:staticcheck // driver.Conn requires Begin.
func (c *wConn) Begin() (driver.Tx, error) { return c.inner.Begin() }

func (c *wConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.inner.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.inner.Begin() //nolint:staticcheck // fallback for drivers without ConnBeginTx
}

// ExecContext and QueryContext observe a statement only when the inner connection
// ran it (not on driver.ErrSkip, where database/sql falls back to Prepare and the
// statement is observed there), so a statement is counted exactly once.
func (c *wConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	e, ok := c.inner.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	res, err := e.ExecContext(ctx, q, args)
	if err != driver.ErrSkip {
		c.o.observe(ctx, q, args)
	}
	return res, err
}

func (c *wConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	qr, ok := c.inner.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := qr.QueryContext(ctx, q, args)
	if err == driver.ErrSkip {
		return rows, err
	}
	p := c.o.observe(ctx, q, args)
	if err != nil {
		return rows, err
	}
	return wrapRows(rows, c.o, p), nil
}

func (c *wConn) Ping(ctx context.Context) error {
	if p, ok := c.inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *wConn) ResetSession(ctx context.Context) error {
	if r, ok := c.inner.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *wConn) IsValid() bool {
	if v, ok := c.inner.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *wConn) CheckNamedValue(nv *driver.NamedValue) error {
	if n, ok := c.inner.(driver.NamedValueChecker); ok {
		return n.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

type wStmt struct {
	inner driver.Stmt
	o     *Oracle
	q     string
}

func (s *wStmt) Close() error  { return s.inner.Close() }
func (s *wStmt) NumInput() int { return s.inner.NumInput() }

//nolint:staticcheck // driver.Stmt requires Exec.
func (s *wStmt) Exec(args []driver.Value) (driver.Result, error) {
	res, err := s.inner.Exec(args)
	s.o.observe(context.Background(), s.q, valuesToNamed(args))
	return res, err
}

//nolint:staticcheck // driver.Stmt requires Query.
func (s *wStmt) Query(args []driver.Value) (driver.Rows, error) {
	rows, err := s.inner.Query(args)
	p := s.o.observe(context.Background(), s.q, valuesToNamed(args))
	if err != nil {
		return rows, err
	}
	return wrapRows(rows, s.o, p), nil
}

func (s *wStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	var res driver.Result
	var err error
	if e, ok := s.inner.(driver.StmtExecContext); ok {
		res, err = e.ExecContext(ctx, args)
	} else {
		res, err = s.inner.Exec(namedToValues(args)) //nolint:staticcheck // fallback
	}
	s.o.observe(ctx, s.q, args)
	return res, err
}

func (s *wStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	var rows driver.Rows
	var err error
	if q, ok := s.inner.(driver.StmtQueryContext); ok {
		rows, err = q.QueryContext(ctx, args)
	} else {
		rows, err = s.inner.Query(namedToValues(args)) //nolint:staticcheck // fallback
	}
	p := s.o.observe(ctx, s.q, args)
	if err != nil {
		return rows, err
	}
	return wrapRows(rows, s.o, p), nil
}

func (s *wStmt) CheckNamedValue(nv *driver.NamedValue) error {
	if n, ok := s.inner.(driver.NamedValueChecker); ok {
		return n.CheckNamedValue(nv)
	}
	if cc, ok := s.inner.(driver.ColumnConverter); ok { //nolint:staticcheck // forwarded for fidelity
		v, err := cc.ColumnConverter(nv.Ordinal - 1).ConvertValue(nv.Value)
		if err != nil {
			return err
		}
		nv.Value = v
		return nil
	}
	return driver.ErrSkip
}

func valuesToNamed(v []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(v))
	for i, x := range v {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: x}
	}
	return out
}

func namedToValues(n []driver.NamedValue) []driver.Value {
	out := make([]driver.Value, len(n))
	for i, x := range n {
		out[i] = x.Value
	}
	return out
}

// wrapRows returns rows unchanged when there is nothing to judge, so a statement
// outside the oracle's scope keeps its driver's exact Rows type and behaviour.
func wrapRows(rows driver.Rows, o *Oracle, p *plan) driver.Rows {
	if p == nil || rows == nil {
		return rows
	}
	idx := -1
	for i, c := range rows.Columns() {
		if equalFold(c, p.column) {
			idx = i
		}
	}
	if idx < 0 {
		return rows
	}
	return &wRows{inner: rows, o: o, p: p, idx: idx}
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x|0x20 != y|0x20 {
			return false
		}
	}
	return true
}

type wRows struct {
	inner driver.Rows
	o     *Oracle
	p     *plan
	idx   int
}

func (r *wRows) Columns() []string { return r.inner.Columns() }
func (r *wRows) Close() error      { return r.inner.Close() }

func (r *wRows) Next(dest []driver.Value) error {
	if err := r.inner.Next(dest); err != nil {
		return err
	}
	if r.idx < len(dest) {
		r.o.row(r.p, dest[r.idx])
	}
	return nil
}

func (r *wRows) HasNextResultSet() bool {
	if n, ok := r.inner.(driver.RowsNextResultSet); ok {
		return n.HasNextResultSet()
	}
	return false
}

func (r *wRows) NextResultSet() error {
	if n, ok := r.inner.(driver.RowsNextResultSet); ok {
		return n.NextResultSet()
	}
	return io.EOF
}

func (r *wRows) ColumnTypeScanType(i int) reflect.Type {
	if t, ok := r.inner.(driver.RowsColumnTypeScanType); ok {
		return t.ColumnTypeScanType(i)
	}
	return reflect.TypeOf(new(any)).Elem()
}

func (r *wRows) ColumnTypeDatabaseTypeName(i int) string {
	if t, ok := r.inner.(driver.RowsColumnTypeDatabaseTypeName); ok {
		return t.ColumnTypeDatabaseTypeName(i)
	}
	return ""
}

func (r *wRows) ColumnTypeLength(i int) (int64, bool) {
	if t, ok := r.inner.(driver.RowsColumnTypeLength); ok {
		return t.ColumnTypeLength(i)
	}
	return 0, false
}

func (r *wRows) ColumnTypeNullable(i int) (bool, bool) {
	if t, ok := r.inner.(driver.RowsColumnTypeNullable); ok {
		return t.ColumnTypeNullable(i)
	}
	return false, false
}

func (r *wRows) ColumnTypePrecisionScale(i int) (int64, int64, bool) {
	if t, ok := r.inner.(driver.RowsColumnTypePrecisionScale); ok {
		return t.ColumnTypePrecisionScale(i)
	}
	return 0, 0, false
}

// Deserialize forwards modernc.org/sqlite's image loader. Test code that reaches
// the raw driver connection through sql.Conn.Raw (fuzzworld.OpenSQLiteFromImage)
// asserts this method on it, and the wrapper is what Raw hands out.
//
// Not forwarded: the pgx *stdlib.Conn that the audit-chain pipeline asserts. Under
// the oracle on Postgres that path reports itself unavailable and uses its fallback.
func (c *wConn) Deserialize(image []byte) error {
	d, ok := c.inner.(interface{ Deserialize([]byte) error })
	if !ok {
		return errors.New("sqltenant: the wrapped connection cannot deserialize an image")
	}
	return d.Deserialize(image)
}
