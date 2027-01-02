package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// TestReadinessCap_SQLiteHasNone: a SQLite server gets no cluster cap (a nil
// interface, not a typed nil), so its readiness loop never starts and /readyz
// never reports it overloaded.
func TestReadinessCap_SQLiteHasNone(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "r.db")), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	require.Nil(t, readinessCap(db, "x"))
	require.Nil(t, readinessCap(nil, "x"))
}

func TestReplicaID_UniquePerProcessStart(t *testing.T) {
	a, b := replicaID(), replicaID()
	require.NotEqual(t, a, b)
	require.LessOrEqual(t, len(a), 128, "fits replica_presence.replica_id")
	require.True(t, strings.Contains(a, "-"))
}
