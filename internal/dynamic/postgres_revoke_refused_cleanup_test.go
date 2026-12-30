package dynamic

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
)

// Issue #6124: when the target refuses the admin the privilege to clean the role up, Revoke
// returns an error that says so (dsn.ErrRevokeAccessDenied) and carries the failed
// statements, not a bare "drop role" message, and the role stays.
func TestPostgresRevoke_RefusedCleanupIsNamedAndKeepsTheRole(t *testing.T) {
	w := newCreateRoleWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// A role the admin has no rights over at all (created by the superuser, owns a table).
	victim := "kx_dyn_t_" + strings.TrimPrefix(w.schema, "kx_t_schema_")
	for _, q := range []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'victimPw0123456789abcdef'", victim),
		fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s", pgx.Identifier{w.dbname}.Sanitize(), victim),
		fmt.Sprintf("GRANT USAGE, CREATE ON SCHEMA %s TO %s", w.schema, victim),
	} {
		_, err := w.super.Exec(ctx, q)
		require.NoError(t, err, q)
	}
	vc, err := w.login(ctx, victim, "victimPw0123456789abcdef")
	require.NoError(t, err)
	_, err = vc.Exec(ctx, fmt.Sprintf("CREATE TABLE %s.victim_owned (id int)", w.schema))
	require.NoError(t, err)
	require.NoError(t, vc.Close(ctx))
	t.Cleanup(func() {
		_, _ = w.super.Exec(context.Background(), fmt.Sprintf("DROP OWNED BY %s", victim))
		_, _ = w.super.Exec(context.Background(), fmt.Sprintf("DROP ROLE IF EXISTS %s", victim))
	})

	err = w.engine().Revoke(ctx, w.adminDSN, victim)
	require.Error(t, err)
	assert.True(t, errors.Is(err, dsn.ErrRevokeAccessDenied), "the refusal is typed: %v", err)
	assert.Contains(t, err.Error(), "drop owned", "the failed cleanup statement is surfaced, not discarded")
	var exists bool
	require.NoError(t, w.super.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", victim).Scan(&exists))
	assert.True(t, exists, "the role is still there: the revoke did not pretend to succeed")
}
