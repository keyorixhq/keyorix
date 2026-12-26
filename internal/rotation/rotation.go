// Package rotation implements backend rotation executors (ADR-047): given a reference
// and a freshly generated value, an executor applies that credential to an upstream
// system (e.g. ALTER ROLE on a database), so an externally-owned secret can be rotated
// in place — not just regenerated inside Keyorix. The backend driver/SDK is contained
// behind each Executor (with a fake-able inner seam), and the Manager is the
// name→executor registry the core consumes.
package rotation

import (
	"fmt"
	"regexp"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/rotation/quote"
)

// PartialRotationError reports that the upstream rotation minted the new credential
// (Value is the value to store in Keyorix) but a follow-up step failed — typically a
// prior, possibly compromised credential that could not be deleted. The new Value
// MUST still be stored (a cloud key API often returns the private key material only
// once, so discarding it would orphan a live key), while the failure is surfaced so
// an operator removes the leftover credential — the rotation did not fully invalidate
// the old one. Err is the underlying cause.
//
// A type alias of ports.RotationPartialError (ADR-109 step 2) so internal/core reads
// this error type off ports without importing this package — the Error()/Unwrap()
// methods live there now, since a type alias cannot carry methods declared here.
type PartialRotationError = ports.RotationPartialError

// Executor applies a new credential to an upstream system during rotation. Rotate sets
// the credential identified by ref (e.g. a database role name) to newValue. It must
// fail (return a non-nil error) rather than partially apply, so the caller only records
// the new value in Keyorix once the upstream change succeeded.
//
// A type alias of ports.RotationExecutor (ADR-109 step 2) so every existing
// implementation of this interface satisfies internal/core's ports.RotationExecutor
// directly, with no adapter.
type Executor = ports.RotationExecutor

// GeneratingExecutor is a rotation backend whose UPSTREAM mints the new value — e.g. a
// cloud access-key API that issues a fresh key pair — rather than accepting a
// Keyorix-generated one. GenerateUpstream performs the upstream rotation and returns the
// new value to store in Keyorix (the candidate value the caller generated is ignored
// for such backends). A backend signals this capability by implementing the interface;
// the rotation flow prefers GenerateUpstream over Rotate when it is present.
//
// A type alias of ports.GeneratingRotationExecutor (ADR-109 step 2); see Executor's
// doc comment above for why.
type GeneratingExecutor = ports.GeneratingRotationExecutor

// CommitAwareGenerator is a GeneratingExecutor that stores the new value (through the
// commit callback) before it deletes any prior credential. A type alias of
// ports.CommitAwareGenerator, which carries the full contract.
type CommitAwareGenerator = ports.CommitAwareGenerator

// Manager holds the configured rotation executors, keyed by name.
type Manager struct {
	execs map[string]Executor
}

// NewManager builds a manager from the given executors (later entries win on a name
// collision, though operators should keep names unique).
func NewManager(execs []Executor) *Manager {
	m := &Manager{execs: make(map[string]Executor, len(execs))}
	for _, e := range execs {
		if e != nil {
			m.execs[e.Name()] = containExecutor(e)
		}
	}
	return m
}

// Get returns the executor registered under name.
func (m *Manager) Get(name string) (Executor, bool) {
	e, ok := m.execs[name]
	return e, ok
}

// CheckRef reports whether the named backend would accept ref under its allowed_refs, without
// contacting the upstream. A backend that cannot say (no ports.RotationRefChecker, or not
// registered) returns nil: the rotation-time check still applies to it.
func (m *Manager) CheckRef(name, ref string) error {
	e, ok := m.execs[name]
	if !ok {
		return nil
	}
	if u, ok := e.(interface{ unwrapInner() Executor }); ok {
		e = u.unwrapInner()
	}
	if chk, ok := e.(ports.RotationRefChecker); ok {
		return chk.CheckRef(ref)
	}
	return nil
}

// Names lists the configured backend names (for discovery), in no particular order.
func (m *Manager) Names() []string {
	names := make([]string, 0, len(m.execs))
	for n := range m.execs {
		names = append(names, n)
	}
	return names
}

// prefixAllowed reports whether ref is permitted by an allowed-refs prefix allowlist: an
// empty list places no restriction; otherwise ref must equal one of the entries, or
// extend one at an explicit segment boundary — never merely share a prefix with one. A
// guardrail on top of the backend admin identity's own privileges. Thin wrapper over
// quote.PrefixAllowed (internal/rotation/quote), moved there so this logic can be fuzzed
// cheaply as a leaf package — see that package's doc.go.
//
// #G46: a raw strings.HasPrefix let an allowed_refs entry of "myapp" also admit
// "myapp2"/"myappadmin" — an unintended superset an operator who configured "myapp"
// (without a trailing delimiter) would not expect. The match must now land on an
// explicit boundary: either the configured prefix's own last character is already
// non-alphanumeric (the pre-existing convention of e.g. "app_" already relies on this —
// the operator's own choice already delimits it), or ref's very next character after the
// prefix is.
func prefixAllowed(allowed []string, ref string) bool { return quote.PrefixAllowed(allowed, ref) }

// checkRefAllowed is the configuration-time form of the allowed_refs gate each executor
// applies in Rotate/GenerateUpstream (ports.RotationRefChecker): same fail-closed rule, same
// wording, no upstream call. kind is the backend type prefix, subject what ref names (role,
// user, account).
func checkRefAllowed(kind, subject, backend string, allowed []string, ref string) error {
	if ref == "" {
		return fmt.Errorf("%s: %s name (ref) is required", kind, subject)
	}
	if len(allowed) == 0 {
		return fmt.Errorf("%s: backend %q has no allowed_refs configured — refusing to rotate (fail-closed)", kind, backend)
	}
	if !prefixAllowed(allowed, ref) {
		return fmt.Errorf("%s: %s %q is not permitted by backend %q's allowed_refs", kind, subject, ref, backend)
	}
	return nil
}

// sqlStringLiteral matches a single-quoted SQL string literal, including the
// standard ”-doubling escape for an embedded quote (used by both PostgreSQL
// and MySQL's default ANSI_QUOTES-off mode).
var sqlStringLiteral = regexp.MustCompile(`'(?:[^']|'')*'`)

// redactSQLError wraps err with a value-free message: the SQL rotation backends
// (postgres.go, mysql.go) inline the new password into an ALTER ROLE/USER
// statement as a quoted literal, and a driver error can echo the failing
// statement or its position back verbatim (e.g. a syntax error near the
// literal) — %w/%v-wrapping that raw error let the LIVE credential egress into
// the rotation-failure SIEM audit Description and the Slack/webhook broadcast
// on a statement-echoing failure (#132). Any single-quoted literal in the
// error text is replaced with a placeholder before the error is ever wrapped,
// so the operator still gets the backend name, ref, and whatever non-literal
// diagnostic context (error class, position) the driver returned.
func redactSQLError(backend, ref string, err error) error {
	redacted := sqlStringLiteral.ReplaceAllString(err.Error(), "'***'")
	return fmt.Errorf("%s: rotate %q: %s", backend, ref, redacted)
}

// connURICredentialPattern matches the userinfo segment of a URI (scheme://user:pass@ or
// scheme://user@) — the shape the admin credential takes in redis.go's and mongodb.go's
// dsn field (redis://user:pass@host, mongodb://user:pass@host). It is greedy up to the LAST
// '@' on the line: a password containing an unescaped '/', '@' or space must not stop the
// match early and leave part of the password in the error text. It can over-redact text
// after the URI that holds an '@'; that is the safe direction. Parse errors do not rely on
// it: conn() reports them as a reason class (dynamic.RedisDSNParseError/MongoDSNParseError),
// because net/url repeats part of such a password outside the URI.
var connURICredentialPattern = regexp.MustCompile(`://[^\r\n]*@`)

// redactConnError wraps err with a value-free message: the Redis and MongoDB rotation
// backends (redis.go, mongodb.go) carry their admin credential IN the DSN/URI itself,
// rather than in a SQL statement — a different leak shape than PostgreSQL/MySQL's
// (redactSQLError above), so a literal-scrubbing SQL redaction doesn't transfer; this is
// a URI-shaped equivalent following the same defensive intent.
//
// Confirmed empirically (see internal/rotation package tests / #132 follow-up): go-redis's
// ParseURL parses the DSN with the stdlib net/url package, and on a malformed DSN,
// net/url's *url.Error stringifies as `parse %q: %s` with the ORIGINAL raw input —
// credentials and all. net/url only redacts userinfo when a caller explicitly calls
// URL.Redacted(); a parse failure never does that. Left unwrapped, a config error as
// mundane as a typo'd port would put the live admin password into the rotation-failure
// SIEM audit Description and the Slack/webhook broadcast — the same failure mode #132
// closed for postgres.go/mysql.go (there via a statement echo; here via a DSN echo).
// MongoDB's connstring parser was checked too and does not echo the raw URI on the
// malformed-DSN cases exercised, but the same redaction is applied to it for defense in
// depth and so a future connstring/driver change can't silently reopen this.
func redactConnError(backend, ref string, err error) error {
	redacted := connURICredentialPattern.ReplaceAllString(err.Error(), "://***@")
	return fmt.Errorf("%s: rotate %q: %s", backend, ref, redacted)
}
