package auditverify

import (
	"context"
	"errors"
	"net"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/keyorixhq/keyorix/internal/dynamic"
)

// postgresOpenError is what OpenPostgres and OpenPostgresConfig return when the
// connection fails. It carries a reason class and nothing else: pgx's connect
// error names the user, database and host ("failed to connect to `user=...
// database=...`: host:port"), its parse error quotes the DSN (the password too
// when pgx cannot find it, e.g. no '@'), and verify-audit prints the error
// (#5285, the DSN-ECHO class of dynamic.DSNParseError). The driver's error is
// not wrapped, so errors.As cannot reach its text either.
type postgresOpenError struct{ reason string }

func (e *postgresOpenError) Error() string {
	return "could not connect to postgres: " + e.reason +
		" (the DSN, user and host are not repeated here because the DSN can contain the password)"
}

// redactPostgresOpenError maps a pgx open/connect error to a reason class.
func redactPostgresOpenError(err error) error {
	if _, ok := errors.AsType[*pgconn.ParseConfigError](err); ok {
		return dynamic.PostgresDSNParseError(err)
	}
	reason := "the connection failed"
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch pgErr.Code {
		case "28P01", "28000":
			reason = "the server rejected the credentials or has no pg_hba.conf entry for this connection (SQLSTATE " + pgErr.Code + ")"
		default:
			reason = "the server refused the connection (SQLSTATE " + pgErr.Code + ")"
		}
	} else if _, ok := errors.AsType[*net.DNSError](err); ok {
		reason = "the host name could not be resolved"
	} else if errors.Is(err, syscall.ECONNREFUSED) {
		reason = "nothing accepted the connection at that host and port"
	} else if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		reason = "the connection timed out"
	}
	return &postgresOpenError{reason: reason}
}

func isTimeout(err error) bool {
	netErr, ok := errors.AsType[net.Error](err)
	return ok && netErr.Timeout()
}
