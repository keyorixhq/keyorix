package store

// #6027: an audit row without hash_version after a versioned row is refused by
// EnsureAuditHashVersionTrigger on PostgreSQL, so an older replica's append
// fails closed instead of breaking the chain for good.

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// hvTriggerStore is a Postgres store in a schema of its own with the trigger
// installed, plus a mutation table the tests roll back with the audit row.
func hvTriggerStore(t *testing.T) (*LocalStorage, *gorm.DB, string) {
	t.Helper()
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	db := pgOpen(t, dsn)
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.SecretAccessLog{}))
	require.NoError(t, EnsureAuditHashVersionTrigger(db))
	require.NoError(t, db.Exec("CREATE TABLE mutation_marker (id int PRIMARY KEY)").Error)
	return NewLocalStorage(db), db, dsn
}

func requireCheckViolation(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var pgErr *pgconn.PgError
	require.True(t, errors.As(err, &pgErr), "want the trigger's PostgreSQL error, got %v", err)
	assert.Equal(t, "23514", pgErr.Code, "check_violation")
	assert.Contains(t, pgErr.Message, "without hash_version after a row with hash_version 3")
}

func hvCount(t *testing.T, db *gorm.DB, table string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Table(table).Count(&n).Error)
	return n
}

// An epoch-14 replica's append after this binary's version 3 row: the direct
// path inside a mutation's transaction (the shape every audited mutation
// takes, AUDIT-MUTATION-TX-1) with the event unstamped, which is that binary's
// statement (hash_version NULL, hashed with the legacy encoding). The append
// fails with the trigger's error, the mutation rolls back with it, no row is
// added, and the chain still verifies; this binary keeps appending.
func TestAuditHashVersionTrigger_OlderReplicaAppendFailsClosed_Postgres(t *testing.T) {
	ls, db, dsn := hvTriggerStore(t)
	ctx := context.Background()
	require.NoError(t, ls.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read", EventTime: time.Now()}))
	require.EqualValues(t, 1, hvCount(t, db, "audit_events"))

	node := uint(7)
	err := ls.WithTransaction(ctx, func(s storage.Storage) error {
		tx := s.(*LocalStorage)
		if err := tx.db.Exec("INSERT INTO mutation_marker VALUES (1)").Error; err != nil {
			return err
		}
		ok := true
		old := &models.AuditEvent{EventType: "secret.updated", SecretNodeID: &node, EventTime: time.Now().Truncate(time.Microsecond), ActorType: "user", Success: &ok}
		return tx.logAuditEventDirectPostgres(ctx, old, &models.SecretAccessLog{SecretNodeID: node, Action: "update", AccessTime: time.Now()})
	})
	requireCheckViolation(t, err)
	assert.Zero(t, hvCount(t, db, "mutation_marker"), "the older replica's mutation must roll back with its refused audit row")
	assert.Zero(t, hvCount(t, db, "secret_access_logs"))
	assert.EqualValues(t, 1, hvCount(t, db, "audit_events"), "no NULL hash_version row may be appended")

	// The same older replica outside a business transaction (its flusher or a
	// separate connection): refused too.
	err = pgOpen(t, dsn).Exec(
		"INSERT INTO audit_events (event_type, event_time, actor_type, success, prev_hash, entry_hash) VALUES ('secret.read', now(), 'user', true, 'x', 'y')").Error
	requireCheckViolation(t, err)

	require.NoError(t, ls.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read", EventTime: time.Now()}))
	v, err := ls.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	assert.True(t, v.Valid, v.Reason)
	assert.EqualValues(t, 2, hvCount(t, db, "audit_events"))
}

// What the trigger lets through: rows written before the upgrade (NULL on an
// empty table and after NULL rows) and a restore's load of them in id order,
// versioned rows included, in one multi-row INSERT; what it refuses: the first
// NULL row after that load's versioned row, also inside one statement.
func TestAuditHashVersionTrigger_LegacyRowsAndRestoreOrderAllowed_Postgres(t *testing.T) {
	_, db, _ := hvTriggerStore(t)
	ins := "INSERT INTO audit_events (id, event_type, event_time, actor_type, success, prev_hash, entry_hash, hash_version) VALUES "
	row := func(id int, v string) string {
		return "(" + strconv.Itoa(id) + ", 'secret.read', now(), 'user', true, 'p', 'e', " + v + ")"
	}
	require.NoError(t, db.Exec(ins+row(1, "NULL")).Error, "a pre-upgrade row on an empty table")
	require.NoError(t, db.Exec(ins+row(2, "NULL")+", "+row(3, "NULL")+", "+row(4, "3")+", "+row(5, "3")).Error,
		"a restore loads pre-upgrade rows, then versioned ones, in id order")
	requireCheckViolation(t, db.Exec(ins+row(6, "3")+", "+row(7, "NULL")).Error)
	requireCheckViolation(t, db.Exec(ins+row(8, "NULL")).Error)
	assert.EqualValues(t, 5, hvCount(t, db, "audit_events"))
}

// SQLite is one process: no older binary appends next to this one, so there
// is nothing to refuse and the installer does nothing.
func TestAuditHashVersionTrigger_SQLiteIsANoOp(t *testing.T) {
	ls := multiRowSQLiteStore(t)
	require.NoError(t, EnsureAuditHashVersionTrigger(ls.db))
	var n int64
	require.NoError(t, ls.db.Raw("SELECT count(*) FROM sqlite_master WHERE type = 'trigger'").Scan(&n).Error)
	assert.Zero(t, n)
}
