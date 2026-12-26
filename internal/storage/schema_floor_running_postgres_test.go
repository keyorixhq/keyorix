// schema_floor_running_postgres_test.go — the real-Postgres counterpart to
// schema_floor_running_test.go: a second, independent connection (a newer
// replica) raises the floor through the production upsert, and the first
// connection (this binary, already running) sees it on its next re-read.
// Gated on KEYORIX_TEST_PG_DSN.
package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/stretchr/testify/require"
)

func TestCheckRunningSchemaFloor_Postgres_RaisedByAnotherReplica(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	dsn := pgIsolatedDatabaseDSN(t, pgTestDSN(t))
	running := pgRawOpen(t, dsn)
	newer := pgRawOpen(t, dsn)

	f := &DefaultStorageFactory{}
	require.NoError(t, f.migrateDatabase(running))
	ctx := context.Background()
	require.NoError(t, CheckRunningSchemaFloor(ctx, running), "floor at this binary's own value")

	// Additive-safe newer epoch: floor unchanged, nothing to stop.
	require.NoError(t, recordSchemaEpochAs(newer, currentSchemaEpoch+1, minCompatibleSchemaEpoch))
	require.NoError(t, CheckRunningSchemaFloor(ctx, running))

	// Floor raised to the binary's own epoch: still fine.
	require.NoError(t, recordSchemaEpochAs(newer, currentSchemaEpoch+1, currentSchemaEpoch))
	require.NoError(t, CheckRunningSchemaFloor(ctx, running))

	// Floor raised above it by the other replica: seen.
	require.NoError(t, recordSchemaEpochAs(newer, currentSchemaEpoch+1, currentSchemaEpoch+1))
	err := CheckRunningSchemaFloor(ctx, running)
	raised, ok := errors.AsType[*SchemaFloorRaisedError](err)
	require.True(t, ok, "want *SchemaFloorRaisedError, got %v", err)
	require.Equal(t, currentSchemaEpoch+1, raised.Floor)
	require.False(t, raised.Corrupt)
}
