// local_audit_chain_direct_postgres_test.go — PERF-AUDIT-LOCK-1: the Postgres
// direct append (logAuditEventDirectPostgres), the path every audit row
// written inside a business transaction takes. pg-gated (KEYORIX_TEST_PG_DSN).
package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

var errRollBackAfterAppend = errors.New("roll back after the append")

// TestDirectAppend_PostgresOneStatementUnderLock pins the statements a
// secret-mutation-shaped transaction runs from the KEYAUDIT lock to COMMIT:
// the linked INSERT and the COMMIT, nothing else, and the access-log INSERT
// before the lock. Every statement in that window holds every other audited
// write in the cluster back. Before PERF-AUDIT-LOCK-1 the window held the
// head SELECT, the events INSERT and the access-log INSERT.
func TestDirectAppend_PostgresOneStatementUnderLock(t *testing.T) {
	ls, tracer := statementCountingPGStore(t)
	ctx := context.Background()
	for i := range 3 {
		before := tracer.len()
		node := uint(7)
		require.NoError(t, ls.WithTransaction(ctx, func(s storage.Storage) error {
			return s.LogAuditEventWithAccessLog(ctx,
				&models.AuditEvent{EventType: "secret.updated", SecretNodeID: &node, Description: fmt.Sprintf("update %d", i), EventTime: time.Now()},
				&models.SecretAccessLog{SecretNodeID: node, Action: "update", AccessTime: time.Now()})
		}))
		got := tracer.since(before)
		lock := slices.IndexFunc(got, func(s string) bool { return strings.Contains(s, "pg_advisory_xact_lock") })
		require.GreaterOrEqual(t, lock, 0, "no KEYAUDIT lock in %q", got)
		after := got[lock+1:]
		require.Len(t, after, 2, "statements after the KEYAUDIT lock: %q", after)
		assert.True(t, strings.HasPrefix(after[0], "WITH h AS"), "the linked INSERT must follow the lock directly, got %q", after[0])
		assert.True(t, strings.EqualFold(after[1], "commit"), "COMMIT must follow the linked INSERT, got %q", after[1])
		access := slices.IndexFunc(got, func(s string) bool { return strings.Contains(s, `"secret_access_logs"`) })
		assert.True(t, access >= 0 && access < lock, "the access-log INSERT must run before the lock: %q", got)
	}
	v, err := ls.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	assert.True(t, v.Valid, v.Reason)
	assert.Equal(t, int64(3), v.ChainedEvents)
}

// TestDirectAppend_PostgresReplicasStayChainedInCommitOrder races, from five
// independent stores (five pools, five process-local mutexes: five replicas),
// in-transaction appends that commit (with and without an access-log row),
// in-transaction appends rolled back after the append, and flusher appends. The
// chain must verify with exactly the committed rows, no fork (each prev_hash
// once), and the access-log rows of exactly the committed transactions.
func TestDirectAppend_PostgresReplicasStayChainedInCommitOrder(t *testing.T) {
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	const replicas, writers, rounds = 5, 8, 6
	stores := make([]*LocalStorage, replicas)
	for i := range replicas {
		db := pgOpen(t, dsn)
		if i == 0 {
			require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.SecretAccessLog{}))
		}
		stores[i] = NewLocalStorage(db)
	}
	ctx := context.Background()
	var mu sync.Mutex
	committedEvents, committedAccess := 0, 0
	errs := make(chan error, replicas*writers*rounds)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for r, ls := range stores {
		for w := range writers {
			wg.Go(func() {
				<-start
				for k := range rounds {
					node := uint(r*100 + w)
					ev := func(tag string) *models.AuditEvent {
						return &models.AuditEvent{EventType: "secret.updated", SecretNodeID: &node,
							Description: fmt.Sprintf("replica %d writer %d round %d %s", r, w, k, tag), EventTime: time.Now()}
					}
					switch (w + k) % 4 {
					case 0: // flusher append, outside any transaction
						if err := ls.LogAuditEvent(ctx, ev("flusher")); err != nil {
							errs <- err
							continue
						}
						mu.Lock()
						committedEvents++
						mu.Unlock()
					case 1: // rolled back after the append
						err := ls.WithTransaction(ctx, func(s storage.Storage) error {
							if err := s.LogAuditEventWithAccessLog(ctx, ev("rolled back"), &models.SecretAccessLog{SecretNodeID: node, Action: "update", AccessTime: time.Now()}); err != nil {
								return err
							}
							return errRollBackAfterAppend
						})
						if !errors.Is(err, errRollBackAfterAppend) {
							errs <- fmt.Errorf("rolled-back transaction: %v", err)
						}
					case 2: // a mutation that does not log its access
						if err := ls.WithTransaction(ctx, func(s storage.Storage) error {
							return s.LogAuditEvent(ctx, ev("no access log"))
						}); err != nil {
							errs <- err
							continue
						}
						mu.Lock()
						committedEvents++
						mu.Unlock()
					default: // the secret-mutation shape
						if err := ls.WithTransaction(ctx, func(s storage.Storage) error {
							return s.LogAuditEventWithAccessLog(ctx, ev("mutation"), &models.SecretAccessLog{SecretNodeID: node, Action: "update", AccessTime: time.Now()})
						}); err != nil {
							errs <- err
							continue
						}
						mu.Lock()
						committedEvents++
						committedAccess++
						mu.Unlock()
					}
				}
			})
		}
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	verifier := NewLocalStorage(pgOpen(t, dsn))
	v, err := verifier.VerifyAuditChain(ctx, nil)
	require.NoError(t, err)
	require.True(t, v.Valid, "chain must verify: %s", v.Reason)
	assert.Equal(t, int64(committedEvents), v.ChainedEvents, "exactly the committed appends are chained")
	assert.Zero(t, v.UnchainedEvents)
	var rows []models.AuditEvent
	require.NoError(t, verifier.DB().Order("id ASC").Find(&rows).Error)
	require.Len(t, rows, committedEvents)
	prevSeen := make(map[string]bool, len(rows))
	for _, row := range rows {
		assert.NotContains(t, row.Description, "rolled back", "a rolled-back append must leave no row")
		assert.False(t, prevSeen[row.PrevHash], "two rows link off one head (fork) at id %d", row.ID)
		prevSeen[row.PrevHash] = true
	}
	var access int64
	require.NoError(t, verifier.DB().Model(&models.SecretAccessLog{}).Count(&access).Error)
	assert.Equal(t, int64(committedAccess), access, "access-log rows of exactly the committed transactions")
}

// TestDirectAppend_PostgresLinkMatchesTheGoEncoding appends, inside
// transactions, events that exercise every hashed field and the encoding's
// edges (multibyte text, empty strings, nil and set pointers, a long diff)
// onto a genesis chain and onto an unchained legacy head. The hash Postgres
// computed must be the Go one over the stored row: the chain verifies, and
// each event carries its stored id and link.
func TestDirectAppend_PostgresLinkMatchesTheGoEncoding(t *testing.T) {
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	db := pgOpen(t, dsn)
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.SecretAccessLog{}))
	ls := NewLocalStorage(db)
	ctx := context.Background()
	u := func(v uint) *uint { return &v }
	f, tr := false, true
	cases := []*models.AuditEvent{
		{EventType: "secret.created", EventTime: time.Now()},
		{EventType: "secret.updated", UserID: u(1), SecretNodeID: u(2), ProjectID: u(3), IPAddress: "2001:db8::1",
			Description: "Пользователь обновил секрет «ключ» — 秘密 🔑", Success: &f, EventTime: time.Now(),
			Diff: `{"value":{"changed":true},"name":{"before":"a","after":"b"}}`, ImpersonatedBy: u(9), ActingAs: u(1),
			Impersonation: true, ActorType: "machine_identity", MachineIdentityID: u(4)},
		{EventType: "secret.deleted", Description: "", Success: &tr, EventTime: time.Unix(0, 0), Diff: strings.Repeat("d", 70000)},
	}
	appendInTx := func(e *models.AuditEvent) {
		t.Helper()
		require.NoError(t, ls.WithTransaction(ctx, func(s storage.Storage) error { return s.LogAuditEvent(ctx, e) }))
		require.NotZero(t, e.ID)
		var stored models.AuditEvent
		require.NoError(t, db.First(&stored, e.ID).Error)
		assert.Equal(t, stored.PrevHash, e.PrevHash)
		assert.Equal(t, stored.EntryHash, e.EntryHash)
		assert.Equal(t, computeAuditEntryHash(&stored, stored.PrevHash), stored.EntryHash, "row %d", e.ID)
	}
	appendInTx(cases[0])
	assert.Equal(t, auditGenesisHash, cases[0].PrevHash, "the first row links to genesis")
	for _, e := range cases[1:] {
		appendInTx(e)
	}

	// An unchained legacy row as the head: the next row links to genesis,
	// as the Go path's `prev == ""` does.
	legacy := &models.AuditEvent{EventType: "legacy", EventTime: time.Now()}
	require.NoError(t, db.Create(legacy).Error)
	next := &models.AuditEvent{EventType: "after.legacy", EventTime: time.Now()}
	appendInTx(next)
	assert.Equal(t, auditGenesisHash, next.PrevHash)
	tail := &models.AuditEvent{EventType: "after.after", EventTime: time.Now()}
	appendInTx(tail)
	assert.Equal(t, next.EntryHash, tail.PrevHash)

	// Two appends in one transaction: the second links to the first, which
	// its statement sees although it is not committed yet.
	first := &models.AuditEvent{EventType: "first.of.two", EventTime: time.Now()}
	second := &models.AuditEvent{EventType: "second.of.two", EventTime: time.Now()}
	require.NoError(t, ls.WithTransaction(ctx, func(s storage.Storage) error {
		if err := s.LogAuditEvent(ctx, first); err != nil {
			return err
		}
		return s.LogAuditEvent(ctx, second)
	}))
	assert.Equal(t, tail.EntryHash, first.PrevHash)
	assert.Equal(t, first.EntryHash, second.PrevHash)
	for _, e := range []*models.AuditEvent{first, second} {
		var stored models.AuditEvent
		require.NoError(t, db.First(&stored, e.ID).Error)
		assert.Equal(t, computeAuditEntryHash(&stored, stored.PrevHash), stored.EntryHash, "row %d", e.ID)
	}
}

// TestDirectAppend_PostgresStoredHashMismatchFailsClosed: when the row
// Postgres stored does not carry the entry_hash the Go encoding gives for it
// (here a trigger rewrites it, standing in for any drift between the SQL and
// the Go encoding), the append fails and the caller's transaction rolls back
// with its mutation; nothing broken is committed.
func TestDirectAppend_PostgresStoredHashMismatchFailsClosed(t *testing.T) {
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	db := pgOpen(t, dsn)
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.SecretAccessLog{}))
	require.NoError(t, db.Exec("CREATE TABLE mutation_marker (id int PRIMARY KEY)").Error)
	require.NoError(t, db.Exec(`CREATE FUNCTION drift_entry_hash() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN NEW.entry_hash := md5(NEW.entry_hash) || md5(NEW.prev_hash); RETURN NEW; END$$`).Error)
	require.NoError(t, db.Exec(`CREATE TRIGGER drift_entry_hash BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION drift_entry_hash()`).Error)
	ls := NewLocalStorage(db)
	ctx := context.Background()
	node := uint(5)
	err := ls.WithTransaction(ctx, func(s storage.Storage) error {
		if err := s.(*LocalStorage).db.Exec("INSERT INTO mutation_marker VALUES (1)").Error; err != nil {
			return err
		}
		return s.LogAuditEventWithAccessLog(ctx, &models.AuditEvent{EventType: "secret.updated", SecretNodeID: &node, EventTime: time.Now()},
			&models.SecretAccessLog{SecretNodeID: node, Action: "update", AccessTime: time.Now()})
	})
	require.Error(t, err, "an append whose stored hash is not the chain encoding's must fail")
	var markers, events, access int64
	require.NoError(t, db.Raw("SELECT count(*) FROM mutation_marker").Scan(&markers).Error)
	require.NoError(t, db.Model(&models.AuditEvent{}).Count(&events).Error)
	require.NoError(t, db.Model(&models.SecretAccessLog{}).Count(&access).Error)
	assert.Zero(t, markers, "the mutation must roll back with its audit row")
	assert.Zero(t, events)
	assert.Zero(t, access)
}
