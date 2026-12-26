package dynamic

import (
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"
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
	Backend string // "postgresql", "mysql", "redis" or "mongodb"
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

// RedisDSNParseError turns an error from redis.ParseURL into a *DSNParseError.
// net/url's *url.Error quotes the raw URL (userinfo included) and, for a password
// with a raw '/', reads the part before the '/' as the port and repeats it as
// `invalid port ":<prefix>"` outside the quoted URL; go-redis repeats the path
// it rejects, which holds the rest of such a password when the prefix is a
// number. A regex over that text cannot know where the password ends.
func RedisDSNParseError(err error) error {
	return &DSNParseError{Backend: "redis", Reason: redisDSNParseReason(err)}
}

// MongoDSNParseError turns an error from options.ClientOptions.Validate after
// ApplyURI (the connstring parse) into a *DSNParseError.
func MongoDSNParseError(err error) error {
	return &DSNParseError{Backend: "mongodb", Reason: mongoDSNParseReason(err)}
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

const escapeUserinfoReason = "a character in the user name or password must be percent-encoded (/ as %2F, @ as %40, : as %3A, a space as %20)"

// urlParseReason maps a net/url parse failure to a fixed reason. The scheme is the
// one the caller's URL is expected to carry.
func urlParseReason(ue *url.Error, scheme string) string {
	if _, ok := errors.AsType[url.EscapeError](ue.Err); ok {
		return "a part of the URL has an invalid percent-encoding"
	}
	msg := ue.Err.Error()
	switch {
	case strings.HasPrefix(msg, "invalid port"):
		return "the port is not a number (a raw / in the password ends the host part early: " + escapeUserinfoReason + ")"
	case strings.Contains(msg, "invalid userinfo"):
		return escapeUserinfoReason
	case strings.HasPrefix(msg, "missing protocol scheme"), strings.HasPrefix(msg, "first path segment in URL cannot contain colon"):
		return "the URL has no " + scheme + ":// scheme"
	}
	return "the URL could not be parsed"
}

// redisDSNParseReason matches net/url's fixed messages through *url.Error and
// the fixed start of go-redis's own messages; neither text is copied.
func redisDSNParseReason(err error) string {
	if err == nil {
		return genericDSNParseReason
	}
	if ue, ok := errors.AsType[*url.Error](err); ok && ue.Err != nil {
		return urlParseReason(ue, "redis")
	}
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "redis: invalid URL scheme"):
		return "the URL scheme is not redis, rediss or unix"
	case strings.HasPrefix(msg, "redis: invalid database number"), strings.HasPrefix(msg, "redis: invalid URL path"):
		return "the URL path is not a database number (a raw / in the password also ends up here: " + escapeUserinfoReason + ")"
	case strings.HasPrefix(msg, "redis: unexpected option"):
		return "a URL query option is not known to the driver"
	case strings.HasPrefix(msg, "redis: invalid "):
		return "a URL query option has a value the driver does not accept"
	case strings.HasPrefix(msg, "redis: empty unix socket path"):
		return "the unix socket path is empty"
	}
	return genericDSNParseReason
}

// mongoDSNParseReason matches the connstring sentinels and the fixed reasons the
// parser appends to them; the text is not copied.
func mongoDSNParseReason(err error) string {
	if err == nil {
		return genericDSNParseReason
	}
	// connectMongoTracked reads the URI with net/url first, which quotes it too.
	if ue, ok := errors.AsType[*url.Error](err); ok && ue.Err != nil {
		return urlParseReason(ue, "mongodb")
	}
	msg := err.Error()
	switch {
	case errors.Is(err, connstring.ErrInvalidPercentEncoding):
		return "a part of the URI has an invalid percent-encoding"
	case errors.Is(err, connstring.ErrInvalidOption):
		return "a URI option is not known to the driver or has a value it does not accept"
	case errors.Is(err, connstring.ErrInvalidConnString) && strings.Contains(msg, "unescaped"):
		return escapeUserinfoReason
	case errors.Is(err, connstring.ErrInvalidConnString) && strings.Contains(msg, "port"):
		return "the port is not a number"
	case errors.Is(err, connstring.ErrInvalidConnString):
		return "the URI is malformed"
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return "the DNS lookup for the mongodb+srv host failed"
	}
	return genericDSNParseReason
}
