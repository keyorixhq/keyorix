package dynamic

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
)

// pgSQLStateSyntaxError and friends are the SQLSTATEs the role-access code branches on.
const (
	pgSQLStateSyntaxError            = "42601"
	pgSQLStateInsufficientPrivilege  = "42501"
	pgSQLStateUndefinedObject        = "42704"
	postgresRoleMembershipOptionsMin = 16 // first major version with GRANT ... WITH INHERIT / SET
)

// postgresMajorVersion reads the server's major version from the server_version
// parameter the server reported at connect time (no query). ok is false when the
// server did not report one or it does not start with a number.
func postgresMajorVersion(conn *pgx.Conn) (major int, ok bool) {
	v := conn.PgConn().ParameterStatus("server_version")
	digits := v
	if i := strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		digits = v[:i]
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return 0, false
	}
	return n, true
}

// grantAdminAccessToRole gives the admin connection's user INHERIT and SET on a role it
// just created (#6124). Since PostgreSQL 16 a CREATEROLE role that creates a role gets
// only ADMIN on it, without INHERIT or SET (unless createrole_self_grant is set), so it
// cannot DROP OWNED BY or DROP ROLE what the creation template granted: the revoke is
// refused and the credential keeps logging in. Older servers need nothing (and refuse
// the syntax): a server that reports a major version below 16 is skipped, and a server
// that does not report one and answers a syntax error is treated as older.
func grantAdminAccessToRole(ctx context.Context, conn *pgx.Conn, ident string) error {
	if major, ok := postgresMajorVersion(conn); ok && major < postgresRoleMembershipOptionsMin {
		return nil
	}
	_, err := conn.Exec(ctx, fmt.Sprintf("GRANT %s TO CURRENT_USER WITH INHERIT TRUE, SET TRUE", ident)) // nosemgrep: go.lang.security.audit.sqli.pgx-sqli.pgx-sqli -- DDL cannot be parameterized; ident is the already-quoted identifier of the role this connection just created, never request input
	if err == nil {
		return nil
	}
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok && pe.Code == pgSQLStateSyntaxError {
		if _, known := postgresMajorVersion(conn); !known {
			return nil // a server that predates the syntax
		}
	}
	return err
}

// revokeCleanupStep runs one best-effort cleanup statement of Revoke. A role that is
// already gone (a retry after DROP ROLE succeeded) answers undefined_object and is not
// an error; any other failure is returned for the caller to report.
func revokeCleanupStep(ctx context.Context, conn *pgx.Conn, sql string) error {
	_, err := conn.Exec(ctx, sql)
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok && pe.Code == pgSQLStateUndefinedObject {
		return nil
	}
	return err
}

// wrapStep labels a cleanup failure with the statement that failed; nil stays nil
// (errors.Join drops it).
func wrapStep(step string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", step, err)
}

// wrapRevokeAccessDenied marks err with dsn.ErrRevokeAccessDenied when any error in it
// is the target refusing the admin role the privilege to clean the role up.
func wrapRevokeAccessDenied(err error) error {
	if err == nil {
		return nil
	}
	for _, e := range unwrapJoined(err) {
		if pe, ok := errors.AsType[*pgconn.PgError](e); ok && pe.Code == pgSQLStateInsufficientPrivilege {
			return fmt.Errorf("%w: %w", dsn.ErrRevokeAccessDenied, err)
		}
	}
	return err
}

func unwrapJoined(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return j.Unwrap()
	}
	return []error{err}
}
