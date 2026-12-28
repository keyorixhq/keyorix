package auditverify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	// Drivers registered directly with database/sql — no GORM, no
	// storage.Storage, per this package's independence requirement (doc.go).
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// Backend identifies which SQL dialect a DB was opened against — needed
// only to pick the right placeholder syntax (SQLite/`?` vs Postgres/`$n`);
// every query issued is otherwise identical across both.
type Backend int

const (
	BackendSQLite Backend = iota
	BackendPostgres
)

// Querier is the read surface every statement of this package goes through:
// a *sql.DB, a *sql.Tx, or any connection pool with the same two methods.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// DB is a minimal, read-oriented handle over an audit database artifact.
type DB struct {
	// sql is the pool this handle opened and Close closes; nil for OnQuerier.
	sql *sql.DB
	// q runs every query: sql, or the caller's querier for OnQuerier.
	q       Querier
	backend Backend
	// cleanup removes the private copy a WAL-mode SQLite file is verified
	// from (sqlite_wal_copy.go); idempotent (sync.OnceFunc); nil for Postgres.
	cleanup func()
	// copyDir is the private copy's directory; "" when there is none.
	copyDir string

	// optionalColumns is the select list for the columns a database written
	// before them lacks (optionalAuditColumns), resolved once per handle.
	optionalColumns     string
	optionalColumnsErr  error
	optionalColumnsOnce sync.Once
}

// OpenSQLiteReadOnly opens an operator-named SQLite artifact (`verify-audit
// --db`, an evidence copy) read-only (file:<path>?mode=ro) — it never writes
// to the artifact being verified, and works unmodified against a copy taken
// from a live deployment. A WAL-mode file (every keyorix database) is opened
// from a private copy of the whole file and its -wal under $TMPDIR, so
// nothing is created beside the artifact and a read-only directory works
// (#4350); Close removes that copy, and RemovePrivateCopy does so for a
// process that exits without Close. A server-owned database is opened with
// OpenSQLiteReadOnlyInPlace instead, so the vault is not copied for it.
func OpenSQLiteReadOnly(path string) (*DB, error) {
	openPath, cleanup := path, func() {}
	if sqliteNeedsPrivateCopy(path) {
		cp, rm, err := copySQLiteToPrivateDir(path)
		if err != nil {
			return nil, fmt.Errorf("open sqlite %s: %w", path, err)
		}
		openPath, cleanup = cp, rm
	}
	db, err := openSQLite(path, openPath, sync.OnceFunc(cleanup))
	if err == nil && openPath != path {
		db.copyDir = filepath.Dir(openPath)
	}
	return db, err
}

// OpenSQLiteReadOnlyInPlace opens a server-owned SQLite file (the configured
// live database, a just-restored one) read-only where it is, without a
// private copy. SQLite may create the file's -wal/-shm beside it, which is
// normal in the server's own data directory; it never writes the main file.
// Use OpenSQLiteReadOnly for an operator-named artifact.
func OpenSQLiteReadOnlyInPlace(path string) (*DB, error) {
	return openSQLite(path, path, func() {})
}

// openSQLite opens openPath read-only and reports errors against path (the
// name the operator gave). cleanup runs on any error and on Close.
func openSQLite(path, openPath string, cleanup func()) (*DB, error) {
	dsn := "file:" + sqliteURIPath.Replace(openPath) + "?mode=ro"
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		cleanup()
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	return &DB{sql: sqlDB, q: sqlDB, backend: BackendSQLite, cleanup: cleanup}, nil
}

// sqliteURIPath percent-escapes the bytes SQLite's URI parser gives a meaning
// in the path ('%', '?', '#'). Unescaped, a file named "a?b.db" opened "a"
// read-write (the "?b.db" became the query and dropped mode=ro), "c#d.db"
// opened "c", and "%41" was decoded: a different file than the one named.
var sqliteURIPath = strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23")

// OpenPostgres opens a Postgres DSN via pgx. A read-only DB role is a
// deployment-level concern (GRANT SELECT ON audit_events, audit_checkpoints,
// system_metadata) — this package issues only SELECT statements regardless.
func OpenPostgres(dsn string) (*DB, error) {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", redactPostgresOpenError(err))
	}
	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("open postgres: %w", redactPostgresOpenError(err))
	}
	return &DB{sql: sqlDB, q: sqlDB, backend: BackendPostgres}, nil
}

// OpenPostgresConfig is OpenPostgres for an already-parsed connection config
// (config.ResolvePostgresConnConfig), so a password resolved from the
// environment reaches the driver without ever being written into a DSN.
func OpenPostgresConfig(cc *pgx.ConnConfig) (*DB, error) {
	sqlDB := stdlib.OpenDB(*cc)
	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("open postgres: %w", redactPostgresOpenError(err))
	}
	return &DB{sql: sqlDB, q: sqlDB, backend: BackendPostgres}, nil
}

// OnQuerier verifies through q, a connection or transaction the caller owns
// and keeps owning: Close does not close it. `admin restore` verifies the
// archive's chain inside its own load transaction this way, before anything
// is installed. Each statement's rows are read to the end before the next
// statement runs, so a single-connection *sql.Tx serves every query. On
// PostgreSQL a failed statement aborts q's transaction, so the caller's
// COMMIT fails too: a failed read can only fail the caller, never pass it.
func OnQuerier(q Querier, backend Backend) *DB {
	return &DB{q: q, backend: backend}
}

// Close closes the underlying connection(s) and removes the private copy a
// WAL-mode SQLite file was verified from, if any.
func (d *DB) Close() error {
	var err error
	if d.sql != nil {
		err = d.sql.Close()
	}
	d.RemovePrivateCopy()
	return err
}

// PrivateCopyDir is the directory holding the private copy this DB reads
// (OpenSQLiteReadOnly on a WAL-mode file), or "" when it reads the artifact
// itself. For telling the operator where the copy of the database is.
func (d *DB) PrivateCopyDir() string { return d.copyDir }

// RemovePrivateCopy deletes the private copy OpenSQLiteReadOnly verifies a
// WAL-mode file from, without closing the handle: for a signal handler that
// exits the process while a query may still be running (Close would wait for
// it). Idempotent and safe to call concurrently with Close; a no-op for a DB
// with no private copy.
func (d *DB) RemovePrivateCopy() {
	if d.cleanup != nil {
		d.cleanup()
	}
}

// Backend reports which dialect this DB was opened against.
func (d *DB) Backend() Backend {
	return d.backend
}

// rebind rewrites `?` placeholders to Postgres `$1, $2, ...` positional
// syntax when needed; a no-op for SQLite, whose driver accepts `?` as-is.
func (d *DB) rebind(query string) string {
	if d.backend != BackendPostgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

const auditEventColumns = `id, event_type, user_id, secret_node_id, project_id, ip_address, ` +
	`description, success, event_time, diff, impersonated_by, acting_as, impersonation, ` +
	`actor_type, prev_hash, entry_hash`

// optionalAuditColumns are read after auditEventColumns, as NULL when the
// table has no such column: machine_identity_id came with #1530 and
// hash_version with hash version 3, so an archive or database written before
// either still verifies, every row as a legacy (NULL version) row. A column
// dropped from a database holding v3 rows does not hide anything: those rows
// then recompute under the v2 encoding and read BROKEN. request_id is never
// hashed; canonical row bytes v1 cover it, so dropping it from a database
// with a closed segment changes that segment's rows_digest.
var optionalAuditColumns = []string{"machine_identity_id", "hash_version", "request_id"}

// auditOptionalColumns returns the select list for optionalAuditColumns
// (", machine_identity_id, hash_version", or NULL in place of a missing one),
// from the table's column names.
func (d *DB) auditOptionalColumns(ctx context.Context) (string, error) {
	d.optionalColumnsOnce.Do(func() {
		q := `SELECT name FROM pragma_table_info('audit_events')`
		if d.backend == BackendPostgres {
			q = `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'audit_events'`
		}
		rows, err := d.q.QueryContext(ctx, q)
		if err != nil {
			d.optionalColumnsErr = fmt.Errorf("read audit_events columns: %w", err)
			return
		}
		defer func() { _ = rows.Close() }()
		have := map[string]bool{}
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				d.optionalColumnsErr = fmt.Errorf("read audit_events columns: %w", err)
				return
			}
			have[strings.ToLower(c)] = true
		}
		if err := rows.Err(); err != nil {
			d.optionalColumnsErr = fmt.Errorf("read audit_events columns: %w", err)
			return
		}
		var b strings.Builder
		for _, c := range optionalAuditColumns {
			if have[c] {
				b.WriteString(", " + c)
			} else {
				b.WriteString(", NULL AS " + c)
			}
		}
		d.optionalColumns = b.String()
	})
	return d.optionalColumns, d.optionalColumnsErr
}

// StreamAuditEvents returns up to limit audit_events rows with id > afterID,
// in ascending id order — the same keyset-paginated shape
// VerifyAuditChain/auditChainVerifyBatch already uses, so a multi-GB audit
// table is never loaded into memory at once. An empty, nil-error result
// means the walk has reached the end of the table.
func (d *DB) StreamAuditEvents(ctx context.Context, afterID uint64, limit int) ([]*AuditEventRow, error) {
	optional, err := d.auditOptionalColumns(ctx)
	if err != nil {
		return nil, err
	}
	q := d.rebind(`SELECT ` + auditEventColumns + optional + ` FROM audit_events WHERE id > ? ORDER BY id ASC LIMIT ?`)
	rows, err := d.q.QueryContext(ctx, q, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("query audit_events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]*AuditEventRow, 0, limit)
	for rows.Next() {
		e, err := scanAuditEventRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit_events: %w", err)
	}
	return out, nil
}

// CountAuditEventsThrough counts the audit_events rows with id <= throughID
// or a NULL id: every row a complete id-ordered walk that ended on throughID
// must have visited.
func (d *DB) CountAuditEventsThrough(ctx context.Context, throughID uint64) (int64, error) {
	var n int64
	q := d.rebind(`SELECT COUNT(*) FROM audit_events WHERE id IS NULL OR id <= ?`)
	if err := d.q.QueryRowContext(ctx, q, throughID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count audit_events: %w", err)
	}
	return n, nil
}

// rowScanner is the subset of *sql.Rows this package's row decoder needs —
// satisfied by *sql.Rows in production and by a fixed in-memory stand-in in
// FuzzAuditChainRowDecode, so the fuzz target can drive the exact same
// decode path with adversarial column values without a live database.
type rowScanner interface {
	Scan(dest ...any) error
}

// scanAuditEventRow decodes one audit_events row. This is the row decoder
// the design's fuzz target (FuzzAuditChainRowDecode) exercises directly:
// nullable integer/bool columns must never panic or silently misclassify a
// NULL as a present value, since a corrupted or adversarially crafted
// SQLite file is explicitly in scope for this package (doc.go).
func scanAuditEventRow(r rowScanner) (*AuditEventRow, error) {
	var e AuditEventRow
	var userID, secretNodeID, projectID, impersonatedBy, actingAs, machineIdentityID, hashVersion sql.NullInt64
	var success, impersonation sql.NullBool
	var eventTime sql.NullTime
	// The text columns are read through NullString: a NULL must reach the walk,
	// which reports it on the row (BROKEN) instead of stopping the run (audit attack A21).
	var eventType, ipAddress, description, diff, actorType, prevHash, entryHash, requestID sql.NullString

	if err := r.Scan(
		&e.ID, &eventType, &userID, &secretNodeID, &projectID, &ipAddress,
		&description, &success, &eventTime, &diff, &impersonatedBy, &actingAs,
		&impersonation, &actorType, &prevHash, &entryHash, &machineIdentityID, &hashVersion, &requestID,
	); err != nil {
		return nil, fmt.Errorf("scan audit_events row: %w", err)
	}
	for _, c := range []struct {
		name  string
		valid bool
	}{
		{"event_type", eventType.Valid}, {"ip_address", ipAddress.Valid}, {"description", description.Valid},
		{"event_time", eventTime.Valid}, {"diff", diff.Valid}, {"impersonation", impersonation.Valid},
		{"actor_type", actorType.Valid}, {"prev_hash", prevHash.Valid}, {"entry_hash", entryHash.Valid},
	} {
		if c.valid {
			continue
		}
		if e.nullColumn == "" {
			e.nullColumn = c.name
		}
		e.nulls |= 1 << canonColumnIndex(c.name)
	}
	if requestID.Valid {
		v := requestID.String
		e.RequestID = &v
	}
	e.EventType, e.IPAddress, e.Description, e.Diff = eventType.String, ipAddress.String, description.String, diff.String
	e.ActorType, e.PrevHash, e.EntryHash = actorType.String, prevHash.String, entryHash.String
	e.EventTime, e.Impersonation = eventTime.Time, impersonation.Bool

	var err error
	if e.UserID, err = nonNegativeUint64(userID, "user_id"); err != nil {
		return nil, err
	}
	if e.SecretNodeID, err = nonNegativeUint64(secretNodeID, "secret_node_id"); err != nil {
		return nil, err
	}
	if e.ProjectID, err = nonNegativeUint64(projectID, "project_id"); err != nil {
		return nil, err
	}
	if e.ImpersonatedBy, err = nonNegativeUint64(impersonatedBy, "impersonated_by"); err != nil {
		return nil, err
	}
	if e.ActingAs, err = nonNegativeUint64(actingAs, "acting_as"); err != nil {
		return nil, err
	}
	if e.MachineIdentityID, err = nonNegativeUint64(machineIdentityID, "machine_identity_id"); err != nil {
		return nil, err
	}
	if hashVersion.Valid {
		v := hashVersion.Int64
		e.HashVersion = &v
	}
	if success.Valid {
		v := success.Bool
		e.Success = &v
	}
	return &e, nil
}

// nonNegativeUint64 converts a nullable signed column to *uint64, returning
// an error instead of silently wrapping a negative value around to a huge
// unsigned one (G115) — this package explicitly treats a corrupted or
// adversarially crafted DB file as in scope (doc.go), so a negative id-like
// column must surface as a decode error, not a fabricated large id.
func nonNegativeUint64(v sql.NullInt64, column string) (*uint64, error) {
	if !v.Valid {
		return nil, nil
	}
	if v.Int64 < 0 {
		return nil, fmt.Errorf("column %s has a negative value %d, which is not a valid row id", column, v.Int64)
	}
	u := uint64(v.Int64)
	return &u, nil
}

// LatestCheckpoint returns the most recently written audit_checkpoints row,
// or (nil, nil) when none exists.
func (d *DB) LatestCheckpoint(ctx context.Context) (*Checkpoint, error) {
	return d.scanCheckpoint(d.q.QueryRowContext(ctx, d.rebind(checkpointColumns+`ORDER BY id DESC LIMIT 1`)))
}

// CheckpointByID returns the audit_checkpoints row with the given id, or
// (nil, nil) when none exists.
func (d *DB) CheckpointByID(ctx context.Context, id uint64) (*Checkpoint, error) {
	return d.scanCheckpoint(d.q.QueryRowContext(ctx, d.rebind(checkpointColumns+`WHERE id = ?`), id))
}

const checkpointColumns = `SELECT id, chained_events, head_id, head_hash, key_version, signature, ` +
	`anchor_token, anchored_at, anchor_provider FROM audit_checkpoints `

func (d *DB) scanCheckpoint(row *sql.Row) (*Checkpoint, error) {
	var cp Checkpoint
	var anchorToken []byte
	var anchoredAt sql.NullTime
	var anchorProvider sql.NullString
	err := row.Scan(&cp.ID, &cp.ChainedEvents, &cp.HeadID, &cp.HeadHash, &cp.KeyVersion,
		&cp.Signature, &anchorToken, &anchoredAt, &anchorProvider)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query audit_checkpoints: %w", err)
	}
	cp.AnchorToken = anchorToken
	if anchoredAt.Valid {
		t := anchoredAt.Time
		cp.AnchoredAt = &t
	}
	cp.AnchorProvider = anchorProvider.String
	return &cp, nil
}

// AuditEntryHashByID returns the entry_hash of the audit_events row with the
// given id; found is false when no such row exists (e.g. truncated away).
func (d *DB) AuditEntryHashByID(ctx context.Context, id uint64) (hash string, found bool, err error) {
	q := d.rebind(`SELECT entry_hash FROM audit_events WHERE id = ?`)
	err = d.q.QueryRowContext(ctx, q, id).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("query audit_events by id: %w", err)
	}
	return hash, true, nil
}

// GetSystemMetadata returns the value stored for key; found is false when
// the key has never been set.
func (d *DB) GetSystemMetadata(ctx context.Context, key string) (value string, found bool, err error) {
	q := d.rebind(`SELECT value FROM system_metadata WHERE key = ?`)
	err = d.q.QueryRowContext(ctx, q, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("query system_metadata: %w", err)
	}
	return value, true, nil
}

// EventRange reports the id and time bounds of the audit_events table.
// empty is true when the table has no rows at all.
//
// Deliberately two plain SELECT ... ORDER BY ... LIMIT 1 queries rather than
// one MIN(id), MAX(id), MIN(event_time), MAX(event_time) query: SQLite (via
// modernc.org/sqlite) does not propagate a column's declared type through an
// aggregate function, so MIN(event_time)/MAX(event_time) comes back as a
// bare string the driver cannot Scan into *time.Time — a plain column
// reference preserves the declared "datetime" type and scans natively.
func (d *DB) EventRange(ctx context.Context) (fromID, toID uint64, fromTime, toTime time.Time, empty bool, err error) {
	var minID, maxID sql.NullInt64
	if err := d.q.QueryRowContext(ctx, `SELECT MIN(id), MAX(id) FROM audit_events`).Scan(&minID, &maxID); err != nil {
		return 0, 0, time.Time{}, time.Time{}, false, fmt.Errorf("query audit_events id range: %w", err)
	}
	if !minID.Valid {
		return 0, 0, time.Time{}, time.Time{}, true, nil
	}
	if err := d.q.QueryRowContext(ctx, `SELECT event_time FROM audit_events ORDER BY id ASC LIMIT 1`).Scan(&fromTime); err != nil {
		return 0, 0, time.Time{}, time.Time{}, false, fmt.Errorf("query audit_events earliest event_time: %w", err)
	}
	if err := d.q.QueryRowContext(ctx, `SELECT event_time FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&toTime); err != nil {
		return 0, 0, time.Time{}, time.Time{}, false, fmt.Errorf("query audit_events latest event_time: %w", err)
	}
	fromIDPtr, err := nonNegativeUint64(minID, "id")
	if err != nil {
		return 0, 0, time.Time{}, time.Time{}, false, err
	}
	toIDPtr, err := nonNegativeUint64(maxID, "id")
	if err != nil {
		return 0, 0, time.Time{}, time.Time{}, false, err
	}
	return *fromIDPtr, *toIDPtr, fromTime, toTime, false, nil
}
