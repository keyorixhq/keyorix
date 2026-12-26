// schema_floor_running_test.go — INV-STORAGE-running-schema-floor: the
// run-time re-read of ADR-101's compatibility floor (CheckRunningSchemaFloor).
// Cases are written relative to currentSchemaEpoch (E) so they stay valid when
// it is bumped.
package storage

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckRunningSchemaFloor_Cases(t *testing.T) {
	e := currentSchemaEpoch
	for _, tc := range []struct {
		name        string
		floor       string // "" = no floor row
		wantRaised  bool
		wantCorrupt bool
	}{
		{"no floor recorded", "", false, false},
		{"floor below the binary's epoch", strconv.Itoa(e - 1), false, false},
		{"floor equal to the binary's epoch", strconv.Itoa(e), false, false},
		{"floor above the binary's epoch", strconv.Itoa(e + 1), true, false},
		{"floor far above the binary's epoch", strconv.Itoa(e + 40), true, false},
		{"non-integer floor", "17abc", true, true},
		{"floor below 1", "0", true, true},
		{"negative floor", "-3", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newEpochFloorTestDB(t)
			stampEpochRows(t, db, strconv.Itoa(e), tc.floor)
			err := CheckRunningSchemaFloor(context.Background(), db)
			if !tc.wantRaised {
				require.NoError(t, err)
				return
			}
			raised, ok := errors.AsType[*SchemaFloorRaisedError](err)
			require.True(t, ok, "want *SchemaFloorRaisedError, got %v", err)
			require.Equal(t, tc.wantCorrupt, raised.Corrupt)
			require.Equal(t, e, raised.BinaryEpoch)
			require.Equal(t, tc.floor, raised.Raw)
			if !tc.wantCorrupt {
				require.Contains(t, err.Error(), "minimum compatible schema epoch of "+tc.floor)
				require.Contains(t, err.Error(), "schema epoch "+strconv.Itoa(e))
			}
		})
	}
}

// TestCheckRunningSchemaFloor_ReadFailureIsNotRaised: a floor that cannot be
// read is "unknown", never "raised": the server must keep running and retry,
// not shut down on a database blip.
func TestCheckRunningSchemaFloor_ReadFailureIsNotRaised(t *testing.T) {
	t.Run("closed connection", func(t *testing.T) {
		db := newEpochFloorTestDB(t)
		stampEpochRows(t, db, strconv.Itoa(currentSchemaEpoch), strconv.Itoa(currentSchemaEpoch+1))
		sqlDB, err := db.DB()
		require.NoError(t, err)
		require.NoError(t, sqlDB.Close())
		err = CheckRunningSchemaFloor(context.Background(), db)
		require.Error(t, err)
		_, raised := errors.AsType[*SchemaFloorRaisedError](err)
		require.False(t, raised, "a read failure must not read as a raised floor: %v", err)
	})
	t.Run("cancelled context", func(t *testing.T) {
		db := newEpochFloorTestDB(t)
		stampEpochRows(t, db, strconv.Itoa(currentSchemaEpoch), strconv.Itoa(currentSchemaEpoch+1))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := CheckRunningSchemaFloor(ctx, db)
		require.Error(t, err)
		_, raised := errors.AsType[*SchemaFloorRaisedError](err)
		require.False(t, raised, "a read failure must not read as a raised floor: %v", err)
	})
}

// TestCheckRunningSchemaFloor_RaisedByRecordSchemaEpoch: the floor a newer
// binary records through the production upsert is seen by an older running
// binary, and an older binary's own record does not hide it.
func TestCheckRunningSchemaFloor_RaisedByRecordSchemaEpoch(t *testing.T) {
	db := newEpochFloorTestDB(t)
	require.NoError(t, recordSchemaEpoch(db))
	require.NoError(t, CheckRunningSchemaFloor(context.Background(), db))
	newer := currentSchemaEpoch + 1
	require.NoError(t, recordSchemaEpochAs(db, newer, newer))
	require.NoError(t, recordSchemaEpoch(db), "an older record is a no-op")
	_, raised := errors.AsType[*SchemaFloorRaisedError](CheckRunningSchemaFloor(context.Background(), db))
	require.True(t, raised)
}
