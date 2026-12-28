package dynamic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createRoleWorld is a real PostgreSQL with a CREATEROLE non-superuser admin (the role
// the docs tell an operator to give Keyorix), a schema the admin may grant on, and the
// admin DSN. Everything is created inside the test and removed in Cleanup.
type createRoleWorld struct {
	super    *pgx.Conn
	adminDSN string
	admin    string
	schema   string
	host     string
	port     string
	dbname   string
}

func newCreateRoleWorld(t *testing.T) *createRoleWorld {
	t.Helper()
	base := os.Getenv("KEYORIX_TEST_PG_DSN")
	if base == "" {
		t.Skip("KEYORIX_TEST_PG_DSN is not set: this test needs a real PostgreSQL 16 or later")
	}
	ctx := context.Background()
	cfg, err := pgx.ParseConfig(base)
	require.NoError(t, err)
	super, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = super.Close(context.Background()) })

	var verNum int
	require.NoError(t, super.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&verNum))
	if verNum < 160000 {
		t.Skipf("PostgreSQL %d: the CREATEROLE rights split (#6124) exists from version 16; KEYORIX_TEST_PG_DSN points at an older server", verNum/10000)
	}

	b := make([]byte, 6)
	_, err = rand.Read(b)
	require.NoError(t, err)
	sfx := hex.EncodeToString(b)
	w := &createRoleWorld{
		super:  super,
		admin:  "kx_t_admin_" + sfx,
		schema: "kx_t_schema_" + sfx,
		host:   cfg.Host,
		port:   fmt.Sprint(cfg.Port),
		dbname: cfg.Database,
	}
	const adminPW = "testAdminPw0123456789abcdef"
	for _, q := range []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN CREATEROLE PASSWORD '%s'", w.admin, adminPW),
		fmt.Sprintf("CREATE SCHEMA %s", w.schema),
		fmt.Sprintf("GRANT USAGE, CREATE ON SCHEMA %s TO %s WITH GRANT OPTION", w.schema, w.admin),
		// CONNECT is not left to PUBLIC on a hardened database: the admin may use it and hand it on.
		fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s WITH GRANT OPTION", pgx.Identifier{cfg.Database}.Sanitize(), w.admin),
	} {
		_, err := super.Exec(ctx, q)
		if err != nil && strings.Contains(err.Error(), "permission denied") {
			t.Skipf("KEYORIX_TEST_PG_DSN's user cannot create roles (%v); the test needs one that can", err)
		}
		require.NoError(t, err, q)
	}
	t.Cleanup(func() {
		c := context.Background()
		_, _ = super.Exec(c, fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", w.schema))
		rows, _ := super.Query(c, "SELECT rolname FROM pg_roles WHERE rolname LIKE 'kx_dyn_%' AND pg_has_role($1, oid, 'MEMBER')", w.admin)
		var leftovers []string
		for rows != nil && rows.Next() {
			var n string
			_ = rows.Scan(&n)
			leftovers = append(leftovers, n)
		}
		if rows != nil {
			rows.Close()
		}
		for _, n := range leftovers {
			_, _ = super.Exec(c, fmt.Sprintf("DROP OWNED BY %s", pgx.Identifier{n}.Sanitize()))
			_, _ = super.Exec(c, fmt.Sprintf("DROP ROLE IF EXISTS %s", pgx.Identifier{n}.Sanitize()))
		}
		_, _ = super.Exec(c, fmt.Sprintf("DROP OWNED BY %s", w.admin))
		_, _ = super.Exec(c, fmt.Sprintf("DROP ROLE IF EXISTS %s", w.admin))
	})
	w.adminDSN = fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable connect_timeout=5", w.host, w.port, w.admin, adminPW, w.dbname)
	return w
}

func (w *createRoleWorld) engine() *PostgresEngine {
	// loopback target: the explicit allow_private_network_targets opt-in a local database needs
	return &PostgresEngine{allowPrivateNetwork: true, transport: plaintextFakeServer}
}

func (w *createRoleWorld) login(ctx context.Context, user, password string) (*pgx.Conn, error) {
	return pgx.Connect(ctx, fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable connect_timeout=5", w.host, w.port, user, password, w.dbname))
}

// Issue #6124: on PostgreSQL 16 or later a CREATEROLE admin has ADMIN on a role it
// creates but neither INHERIT nor SET, so DROP OWNED BY and DROP ROLE were refused and the
// revoked credential kept logging in. Issue now grants the admin INHERIT and SET; revoke
// drops a role that owns an object the template let it create, and the login is refused.
func TestPostgresRevoke_CreateRoleAdminDropsRoleThatOwnsObjects(t *testing.T) {
	w := newCreateRoleWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	e := w.engine()

	tmpl := fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO {{name}}; GRANT USAGE, CREATE ON SCHEMA %s TO {{name}}", pgx.Identifier{w.dbname}.Sanitize(), w.schema)
	cred, role, err := e.Issue(ctx, w.adminDSN, tmpl, time.Hour)
	require.NoError(t, err)

	// The credential works and creates an object, so the role owns something to clean up.
	c, err := w.login(ctx, cred.Username, cred.Password)
	require.NoError(t, err, "the issued credential logs in")
	_, err = c.Exec(ctx, fmt.Sprintf("CREATE TABLE %s.owned (id int)", w.schema))
	require.NoError(t, err)
	require.NoError(t, c.Close(ctx))

	require.NoError(t, e.Revoke(ctx, w.adminDSN, role), "revoke drops a role that owns an object")

	_, err = w.login(ctx, cred.Username, cred.Password)
	require.Error(t, err, "the revoked credential no longer logs in")
	var exists bool
	require.NoError(t, w.super.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", role).Scan(&exists))
	assert.False(t, exists, "the role is gone")

	require.NoError(t, e.Revoke(ctx, w.adminDSN, role), "a retry on an already dropped role succeeds")
}
