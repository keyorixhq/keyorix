package storage

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPostgresPoolHeadroomWarning_Replicas is the PG-CONN-BUDGET-1 guard (PERF-HA-BASELINE-1
// F4): the defaults (45 per replica) fit one replica on a default server (100 slots, 3
// reserved) but not three, and the warning names the per-replica figure, the replica count
// and the server's usable slots and both remedies.
func TestPostgresPoolHeadroomWarning_Replicas(t *testing.T) {
	perReplica := DefaultPostgresMaxOpenConns + lockPoolsSize + NativeReadPoolMaxSize
	require.Equal(t, 45, perReplica, "the brief's per-replica figure; update docs/operations if the defaults change")

	assert.Empty(t, postgresPoolHeadroomWarning(DefaultPostgresMaxOpenConns, 0, 1, 100, 3), "one replica fits")
	assert.Empty(t, postgresPoolHeadroomWarning(DefaultPostgresMaxOpenConns, 0, 2, 100, 3), "two replicas (90) fit 97")
	assert.Empty(t, postgresPoolHeadroomWarning(DefaultPostgresMaxOpenConns, 0, 0, 100, 3), "unset counts as one")
	assert.Empty(t, postgresPoolHeadroomWarning(DefaultPostgresMaxOpenConns, 0, -4, 100, 3), "negative counts as one")

	msg := postgresPoolHeadroomWarning(DefaultPostgresMaxOpenConns, 0, 3, 100, 3)
	require.NotEmpty(t, msg, "three replicas (135) do not fit 97")
	for _, want := range []string{
		"each replica opens up to 45",
		"3 replica(s)",
		"135 in total",
		"allows only 97 non-superuser connections",
		"lower storage.database.max_open_conns",
		"raise max_connections",
		"SQLSTATE 53300",
	} {
		assert.Contains(t, msg, want)
	}

	// the boundary: exactly the usable slots passes, one over warns
	assert.Empty(t, postgresPoolHeadroomWarning(DefaultPostgresMaxOpenConns, 0, 3, 3*perReplica+3, 3))
	assert.NotEmpty(t, postgresPoolHeadroomWarning(DefaultPostgresMaxOpenConns, 0, 3, 3*perReplica-1+3, 3))
}
