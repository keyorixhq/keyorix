package rotation

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakePG struct {
	sql    string
	called bool
	err    error
}

func (f *fakePG) Exec(_ context.Context, sql string) error {
	f.called = true
	f.sql = sql
	return f.err
}
func (f *fakePG) Close(context.Context) {}

func pgWith(fake *fakePG, allowed ...string) *PostgresExecutor {
	e := NewPostgresExecutor("pg", "postgres://admin@db/postgres", allowed)
	e.newConn = func(context.Context, string) (pgConn, error) { return fake, nil }
	return e
}

func TestPostgres_TypeAndName(t *testing.T) {
	e := NewPostgresExecutor("prod-pg", "dsn", nil)
	assert.Equal(t, "prod-pg", e.Name())
	assert.Equal(t, "postgresql", e.Type())
}

func TestPostgres_RotateBuildsAlterRole(t *testing.T) {
	fake := &fakePG{}
	require.NoError(t, pgWith(fake, "app_").Rotate(context.Background(), "app_svc", "n3wp4ss"))
	assert.True(t, fake.called)
	assert.Equal(t, `ALTER ROLE "app_svc" WITH PASSWORD E'n3wp4ss'`, fake.sql)
}

// A crafted role name / password cannot break out of the statement: identifiers double
// internal double-quotes, literals double internal single-quotes.
func TestPostgres_RotateEscapesInjection(t *testing.T) {
	fake := &fakePG{}
	err := pgWith(fake, `ro"le`).Rotate(context.Background(), `ro"le`, `pa'ss`)
	require.NoError(t, err)
	assert.Equal(t, `ALTER ROLE "ro""le" WITH PASSWORD E'pa''ss'`, fake.sql)
}

// Fail-closed: a backend with no allowed_refs refuses to rotate (it never reaches the
// backend), bounding which upstream principals a configured rotation can touch.
func TestPostgres_RotateFailsClosedWithoutAllowedRefs(t *testing.T) {
	fake := &fakePG{}
	err := pgWith(fake).Rotate(context.Background(), "any_role", "v") // no allowed_refs
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no allowed_refs")
	assert.False(t, fake.called)
}

func TestPostgres_RotateErrors(t *testing.T) {
	t.Run("empty ref", func(t *testing.T) {
		fake := &fakePG{}
		require.Error(t, pgWith(fake).Rotate(context.Background(), "", "v"))
		assert.False(t, fake.called)
	})
	t.Run("empty value", func(t *testing.T) {
		fake := &fakePG{}
		require.Error(t, pgWith(fake).Rotate(context.Background(), "role", ""))
		assert.False(t, fake.called)
	})
	t.Run("allowed_refs guardrail", func(t *testing.T) {
		fake := &fakePG{}
		e := pgWith(fake, "app_")
		err := e.Rotate(context.Background(), "root", "v")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not permitted")
		assert.False(t, fake.called, "a disallowed ref must not reach the backend")
	})
	t.Run("missing dsn", func(t *testing.T) {
		fake := &fakePG{}
		e := NewPostgresExecutor("pg", "", []string{"role"}) // allowed, but no DSN
		e.newConn = func(context.Context, string) (pgConn, error) { return fake, nil }
		err := e.Rotate(context.Background(), "role", "v")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no admin DSN")
		assert.False(t, fake.called)
	})
	t.Run("backend error propagates", func(t *testing.T) {
		fake := &fakePG{err: errors.New("permission denied for role")}
		err := pgWith(fake, "role").Rotate(context.Background(), "role", "v")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "permission denied")
	})
	// #132: a driver error that echoes the failing statement (containing the new
	// password as a quoted literal) must not leak that literal into the returned
	// error — it flows unsanitized into the SIEM audit Description and the
	// rotation-failure Slack/webhook broadcast.
	t.Run("backend error echoing the statement is redacted", func(t *testing.T) {
		fake := &fakePG{err: errors.New(`syntax error at or near "WITH" — statement: ALTER ROLE "app_svc" WITH PASSWORD 'S3cr3t-Live-Value!'`)}
		err := pgWith(fake, "app_").Rotate(context.Background(), "app_svc", "S3cr3t-Live-Value!")
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "S3cr3t-Live-Value!", "the live credential must never appear in the returned error")
		assert.Contains(t, err.Error(), "app_svc", "the ref is still useful diagnostic context")
		assert.Contains(t, err.Error(), `'***'`, "the redacted literal is replaced with a placeholder, not silently dropped")
	})
}

// The REAL pgx.ParseConfig path (no newConn override) with a malformed admin DSN whose
// password contains "/", "@" or ":": pgx quotes the DSN in its error, so only the
// reason class may leave Rotate.
func TestPostgres_ConnErrorRedactsDSNPasswordWithSpecialChars(t *testing.T) {
	for _, pw := range dsnLeakPasswords {
		t.Run(pw, func(t *testing.T) {
			e := NewPostgresExecutor("pg", "postgres://admin:"+pw+"@127.0.0.1:notaport/db", []string{"svc-"})
			err := e.Rotate(context.Background(), "svc-app", "newpw")
			require.Error(t, err)
			assert.NotContains(t, err.Error(), pw)
			assert.NotContains(t, err.Error(), "Live", "no fragment of the password may remain")
		})
	}
}
