package dynamic

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// DSNParseError reports a connection string a database driver refused to parse.
// It carries a backend name and a reason from the fixed lists below and nothing
// else: pgconn.ParseConfigError quotes the whole string (redacting only a
// password pgx itself can find), and go-sql-driver/mysql repeats the database
// name and parameter values it rejected, so a typo such as postgres://user:secret
// (no '@') or user:pw/secret%zz put the secret into an error that reaches a log,
// an API response or the audit trail (DSN-ECHO-FAMILY-1; same class as
// FIX-DSN-ECHO-2 in internal/config, which keeps its own copy to avoid an import
// cycle). The driver's error is deliberately not wrapped, so errors.Is/As cannot
// reach its text either. No caller inspects it that way.
type DSNParseError struct {
	Backend string // "postgresql" or "mysql"
	Reason  string
}

func (e *DSNParseError) Error() string {
	return "invalid " + e.Backend + " connection settings: " + e.Reason +
		" (the connection string is not repeated here because it can contain the password)"
}

// PostgresDSNParseError turns an error from pgx.ParseConfig*/pgconn.ParseConfig*
// into a *DSNParseError. The driver's text is only matched, never copied.
func PostgresDSNParseError(err error) error {
	return &DSNParseError{Backend: "postgresql", Reason: postgresDSNParseReason(err)}
}

// MySQLDSNParseError turns an error from mysql.ParseDSN into a *DSNParseError.
func MySQLDSNParseError(err error) error {
	return &DSNParseError{Backend: "mysql", Reason: mysqlDSNParseReason(err)}
}

const genericDSNParseReason = "the connection string could not be parsed"

func postgresDSNParseReason(err error) string {
	pce, ok := errors.AsType[*pgconn.ParseConfigError](err)
	if !ok {
		return genericDSNParseReason
	}
	text := pce.Error()
	switch {
	case strings.Contains(text, "`: invalid port"):
		return "the port is not a number"
	case strings.Contains(text, "`: failed to parse as URL"):
		return "the URL form could not be parsed"
	case strings.Contains(text, "`: failed to parse as keyword/value"):
		return "the keyword=value form could not be parsed"
	}
	return genericDSNParseReason
}

// mysqlDSNParseReason matches only the fixed start of the driver's messages
// ("invalid DSN: ...", `invalid dbname "..."`, "invalid bool value: ..."); what
// follows the prefix is where the driver quotes the string, and is not copied.
func mysqlDSNParseReason(err error) string {
	if err == nil {
		return genericDSNParseReason
	}
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "invalid DSN:"):
		return "the DSN is malformed (an address is not terminated, a character is not escaped or the slash before the database name is missing)"
	case strings.HasPrefix(msg, "invalid dbname"):
		return "the database name is not valid URL escaping"
	case strings.HasPrefix(msg, "invalid "), strings.HasPrefix(msg, "unknown "):
		return "a DSN parameter has a value the driver does not accept"
	}
	return genericDSNParseReason
}
