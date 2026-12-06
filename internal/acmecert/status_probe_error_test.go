package acmecert

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReadStatus_ProbeErrorIsReturned: a database whose catalog query fails
// (here a closed handle) is an error, not "the cache table is absent" with an
// empty, successful status (#5095, #5184).
func TestReadStatus_ProbeErrorIsReturned(t *testing.T) {
	cfg := acmeConfig("https://ca.example/dir", "443")
	db := openSQLite(t, newDBPath(t))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	_, err = ReadStatus(context.Background(), db, cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the ACME cache could not be read")
}

// TestReadStatus_AbsentTableIsAnEmptyStatus: a readable database without the
// cache table (a server that never ran source acme) is an empty status, not an
// error: the other side of the probe.
func TestReadStatus_AbsentTableIsAnEmptyStatus(t *testing.T) {
	cfg := acmeConfig("https://ca.example/dir", "443")
	db := openSQLite(t, newDBPath(t))
	require.NoError(t, db.Migrator().DropTable("acme_cache"))

	st, err := ReadStatus(context.Background(), db, cfg)
	require.NoError(t, err)
	assert.Empty(t, st.Certificates)
}
