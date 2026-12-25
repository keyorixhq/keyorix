package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditLinkedSQLEntry renders the linked INSERT (auditLinkedInsert) for e, runs
// it in a transaction that is rolled back, so the chain head the next call sees
// is unchanged, and returns the prev_hash and entry_hash Postgres computed.
func auditLinkedSQLEntry(t *testing.T, ls *LocalStorage, e models.AuditEvent) (prev, entry string, err error) {
	t.Helper()
	errRollback := errors.New("rollback")
	txErr := ls.db.WithContext(context.Background()).Transaction(func(tx *gorm.DB) error {
		sql, vars, rerr := auditLinkedInsert(tx, &e)
		if rerr != nil {
			return rerr
		}
		var id uint
		if serr := tx.Statement.ConnPool.QueryRowContext(context.Background(), sql, vars...).Scan(&id, &prev, &entry); serr != nil {
			return serr
		}
		return errRollback
	})
	if errors.Is(txErr, errRollback) {
		return prev, entry, nil
	}
	return "", "", txErr
}

// TestAuditLinkedSQL_EveryFieldMatchesGoEncoding is the Postgres-side half of
// TestAuditEntryHash_EveryFieldHashedOrExempt (AUDIT-VERIFY-GAPS-1, L-1): for one
// row per models.AuditEvent field, changed in that field alone, the entry_hash
// the linked INSERT computes in SQL (auditLinkedInsert) equals
// computeAuditEntryHash over the same prev_hash, and it differs from the
// unchanged row's hash exactly when the Go side's does. A field the Go side
// hashes but the SQL side drops (or the reverse) fails here, which the write/
// verify round trips do not pin per field.
func TestAuditLinkedSQL_EveryFieldMatchesGoEncoding(t *testing.T) {
	ls := multiRowPGStore(t)
	u := func(v uint) *uint { return &v }
	tr, req := true, "req-1"
	base := models.AuditEvent{
		EventType: "secret.read", UserID: u(1), SecretNodeID: u(2), ProjectID: u(3),
		IPAddress: "127.0.0.1", Description: "d", Success: &tr,
		EventTime: time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC), Diff: `{"a":1}`,
		ImpersonatedBy: u(4), ActingAs: u(5), Impersonation: true, ActorType: "user",
		MachineIdentityID: u(6), RequestID: &req,
	}
	stampAuditHashVersion(&base)

	basePrev, baseSQL, err := auditLinkedSQLEntry(t, ls, base)
	require.NoError(t, err)
	require.Equal(t, auditGenesisHash, basePrev, "premise: an empty table links to the genesis hash")
	baseGo := computeAuditEntryHash(&base, basePrev)
	require.NotEmpty(t, baseGo)
	require.Equal(t, baseGo, baseSQL, "the unchanged row must agree on both sides")

	typ := reflect.TypeFor[models.AuditEvent]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		t.Run(f.Name, func(t *testing.T) {
			e := base
			mutateAuditField(t, f, reflect.ValueOf(&e).Elem().Field(i))
			goHash := computeAuditEntryHash(&e, basePrev)
			prev, sqlHash, serr := auditLinkedSQLEntry(t, ls, e)
			if goHash == "" {
				// A version outside the registry has no encoding: the SQL side must
				// refuse to render the statement rather than invent a hash.
				require.Error(t, serr, "%s: Go has no encoding, SQL must not either", f.Name)
				return
			}
			require.NoError(t, serr)
			require.Equal(t, basePrev, prev)
			require.Equal(t, goHash, sqlHash, "%s: SQL and Go disagree on the same row", f.Name)
			goChanged, sqlChanged := goHash != baseGo, sqlHash != baseSQL
			require.Equal(t, goChanged, sqlChanged, "%s: hash changes on one side only (go=%v sql=%v)", f.Name, goChanged, sqlChanged)
			if _, exempt := auditEntryHashExempt[f.Name]; !exempt {
				require.True(t, sqlChanged, "%s is hashed on the Go side and must change the SQL hash", f.Name)
			}
		})
	}
}
