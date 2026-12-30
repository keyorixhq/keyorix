package handlers

import (
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// STEPUP-GRANT-GUARD-1 item 4: the post-verdict panic parity tests of
// login_post_verdict_panic_slot_test.go run on SQLite only, and the claim they pin (a
// panic after the credential matched keeps the LoginAttempt slot, one before it releases
// it; a post-verdict panic is denied like its error) is a statement about a transaction
// that rolls back. SQLite and PostgreSQL differ exactly there (PostgreSQL aborts the
// transaction at the failed statement, SQLite does not), so the two highest-value cases
// run again over a PostgreSQL schema, with the same case tables (verifyMFAPanicSlotCases,
// finishWebAuthnPanicSlotCases). They skip without KEYORIX_TEST_PG_DSN; the DSN comes from
// the environment only.

var pgPanicSlotSchemaSeq atomic.Int64

// openPGSchemaDB returns a gorm handle on a fresh, empty schema of the PostgreSQL database
// KEYORIX_TEST_PG_DSN names; the schema is dropped when the test ends.
func openPGSchemaDB(t *testing.T, prefix string) *gorm.DB {
	t.Helper()
	pgDSN := os.Getenv("KEYORIX_TEST_PG_DSN")
	if pgDSN == "" {
		t.Skip("KEYORIX_TEST_PG_DSN not set")
	}
	schema := fmt.Sprintf("%s_%d_%d", prefix, os.Getpid(), pgPanicSlotSchemaSeq.Add(1))
	admin, err := gorm.Open(postgres.Open(pgDSN), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	if sqlDB, err := admin.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() }) // runs after the DROP below
	}
	require.NoError(t, admin.Exec("DROP SCHEMA IF EXISTS "+schema+" CASCADE").Error)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() { _ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error })

	db, err := gorm.Open(postgres.Open(pgdsn.PGSearchPathDSN(pgDSN, schema)), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() }) // runs before the DROP above
	}
	return db
}

func TestVerifyMFA_PanicKeepsTheSlotOnlyAfterTheVerdict_Postgres(t *testing.T) {
	verifyMFAPanicSlotCases(t, func(t *testing.T) (*AuthHandler, *faultstorage.FaultyStorage, string, time.Time, *gorm.DB) {
		return newIdentityFailClosedTestHandlerOn(t, func(t *testing.T) *gorm.DB { return openPGSchemaDB(t, "pgpanicmfa") })
	})
}

func TestFinishWebAuthnLogin_PanicKeepsTheSlotOnlyAfterTheVerdict_Postgres(t *testing.T) {
	finishWebAuthnPanicSlotCases(t, func(t *testing.T) (*AuthHandler, *faultstorage.FaultyStorage, *gorm.DB) {
		return newWebAuthnCompletionEnvOn(t, nil, func(t *testing.T) *gorm.DB { return openPGSchemaDB(t, "pgpanicwa") })
	})
}
