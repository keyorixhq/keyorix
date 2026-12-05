package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// postgresDSNParseError reports a connection string pgx refused to parse. It
// never wraps or quotes pgx's error: pgconn.ParseConfigError.Error quotes the
// whole string and redacts only a password pgx itself can find
// (user:pass@ or password=), so a typo such as postgres://user:secret (no
// '@') or a bad port put the secret into validation errors and logs
// (FuzzConfigLoadValidate, seed 2f2e3edaa9e90323). The message names the
// setting and a reason from the fixed lists below; no byte of the string or of
// pgx's text reaches it. No caller inspects the pgx error with errors.Is/As.
func postgresDSNParseError(d *DatabaseConfig, err error) error {
	setting := "storage.database"
	if d.DSN != "" {
		setting = "storage.database.dsn"
	}
	return fmt.Errorf("%s: invalid PostgreSQL connection settings: %s "+
		"(the connection string is not repeated here because it can contain the password)",
		setting, postgresDSNParseReason(err))
}

// pgxParseReasons maps the messages pgx (v5.13) puts after the quoted string
// in a ParseConfigError ("cannot parse `<dsn>`: <msg>") to a reason. They are
// only matched, never copied. TestPostgresDSNParseReason_NamesTheProblem
// fails if a pgx upgrade rewords one, instead of the reason silently falling
// back to the generic one.
var pgxParseReasons = []struct{ msg, reason string }{
	{"invalid port", "the port is not a number"},
	{"could not match ", "the number of ports does not match the number of hosts"},
	{"invalid connect_timeout", "connect_timeout is not a valid number"},
	{"invalid sslcertmode", "sslcertmode has an unknown value"},
	{"failed to configure TLS", "the TLS settings (sslmode, sslrootcert, sslcert, sslkey) cannot be used"},
	{"failed to read service", "the service file or service name cannot be read"},
	{"unknown target_session_attrs value", "target_session_attrs has an unknown value"},
	{"min_protocol_version cannot be greater", "min_protocol_version is greater than max_protocol_version"},
	{"invalid min_protocol_version", "min_protocol_version has an unknown value"},
	{"invalid max_protocol_version", "max_protocol_version has an unknown value"},
	{"unknown channel_binding value", "channel_binding has an unknown value"},
	{"invalid require_auth", "require_auth has an unknown value"},
	{"cannot parse statement_cache_capacity", "statement_cache_capacity is not a valid number"},
	{"cannot parse description_cache_capacity", "description_cache_capacity is not a valid number"},
	{"invalid default_query_exec_mode", "default_query_exec_mode has an unknown value"},
}

// pgxSyntaxReasons maps the errors pgx wraps under "failed to parse as URL" and
// "failed to parse as keyword/value" (pgconn parseURLSettings, uriDecode,
// parseKeywordValueSettings). Several of them quote part of the string.
var pgxSyntaxReasons = []struct{ msg, reason string }{
	{"forbidden NUL byte", "it contains a NUL byte"},
	{"IPv6 host address", "an IPv6 host address is malformed"},
	{"unexpected character", "an unexpected character in the URL"},
	{"key/value separator", "a URL query parameter is malformed"},
	{"unexpected spaces", "a URL part contains a space (write it as %20)"},
	{"percent-encoded", "a percent-encoded sequence is invalid"},
	{`missing "=" after`, "a keyword has no '=' after it"},
	{"unterminated quoted string", "a quoted value is not terminated"},
	{"invalid keyword/value", "a keyword or value is malformed"},
}

// postgresDSNParseReason names why pgx rejected the string, from the lists
// above, or a generic reason when nothing matches.
func postgresDSNParseReason(err error) string {
	pce, ok := errors.AsType[*pgconn.ParseConfigError](err)
	if !ok {
		return "the connection string could not be parsed"
	}
	text := pce.Error()
	if inner := pce.Unwrap(); inner != nil {
		form := ""
		switch {
		case strings.Contains(text, "`: failed to parse as URL"):
			form = "the URL form could not be parsed"
		case strings.Contains(text, "`: failed to parse as keyword/value"):
			form = "the keyword=value form could not be parsed"
		}
		if form != "" {
			innerText := inner.Error()
			for _, r := range pgxSyntaxReasons {
				if strings.Contains(innerText, r.msg) {
					return form + ": " + r.reason
				}
			}
			return form
		}
	}
	for _, r := range pgxParseReasons {
		if strings.Contains(text, "`: "+r.msg) {
			return r.reason
		}
	}
	return "the connection string could not be parsed"
}
