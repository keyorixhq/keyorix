package dynamic

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/netutil"
)

// MySQLEngine mints short-lived MySQL accounts using the admin DSN and drops them
// on revoke. Unlike PostgreSQL (whose roles carry a VALID UNTIL that disables them
// at expiry), MySQL has no per-account expiry timestamp, so a lease's TTL is
// enforced solely by the dynamic-secrets auto-revoke sweeper (ADR-035) — the
// sweeper must be enabled for MySQL credentials to expire. The DROP at revoke is
// the authoritative teardown either way.
//
// The admin DSN is in go-sql-driver/mysql format, e.g.
// "admin:pass@tcp(db.internal:3306)/". Username and password are crypto/rand from
// an identifier/quote-safe alphabet (lowercase+digits), so neither can break out
// of the surrounding quotes; the creation template is operator-authored (trusted)
// and is the documented SQL-injection trust boundary.
type MySQLEngine struct {
	// allowPrivateNetwork mirrors dynamic_secrets.allow_private_network_targets
	// (see New). When false, every connection re-validates the resolved
	// target address and refuses a private/link-local one (G48).
	allowPrivateNetwork bool
	// transport is the operator's transport policy (#4374, see sqlTransportPolicy).
	transport sqlTransportPolicy
}

func (e *MySQLEngine) BackendType() string      { return "mysql" }
func (e *MySQLEngine) IsEphemeralBackend() bool { return false }

// RevokeInvalidatesCredential is always true: DROP USER really removes the
// account, so a subsequent connection attempt with it fails immediately.
func (e *MySQLEngine) RevokeInvalidatesCredential(_ string) bool { return true }

// SupportsNativeExpiry is false: MySQL users have no VALID UNTIL, so lease expiry
// is enforced only by the auto-revoke sweeper (which must be enabled).
func (e *MySQLEngine) SupportsNativeExpiry() bool { return false }

// mysqlHost is the host part of the created account ('user'@'%'). Restricting it
// further is a deployment concern best expressed via the creation template/grants.
const mysqlHost = "%"

// mysqlAccountRef renders the quoted account reference 'user'@'%' used in CREATE
// USER / GRANT / DROP USER. user is crypto/rand from a quote-free alphabet, so it
// cannot break out of the quotes. assertSafeUsername is a fail-closed second layer
// (MySQL has no pgx.Identifier.Sanitize equivalent): even if the alphabet were
// ever widened, an unexpected character aborts before any SQL is built.
func mysqlAccountRef(user string) string {
	return fmt.Sprintf("'%s'@'%s'", user, mysqlHost)
}

// assertSafeUsername rejects any username containing a character outside the
// generated alphabet ([a-z0-9_]), so the fmt.Sprintf'd account name can never be
// an injection vector regardless of where the name came from.
// assertSafeUsername is a shared defense-in-depth guard for every engine: a
// dynamic username must be the quote-free [a-z0-9_] alphabet the generator
// produces, so a tampered stored role name can never carry injection metacharacters
// into a target command. Backend-agnostic (used by MySQL, MongoDB, Redis).
func assertSafeUsername(user string) error {
	if user == "" {
		return fmt.Errorf("empty dynamic-secret username")
	}
	for _, r := range user {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return fmt.Errorf("refusing unsafe dynamic-secret username %q", user)
		}
	}
	return nil
}

// openMySQLAdmin opens Issue's admin connection. A variable so tests can hand Issue
// a fake driver that panics after CREATE USER (see dropUserOnPanic).
var openMySQLAdmin = openMySQLTracked

func (e *MySQLEngine) Issue(ctx context.Context, adminDSN, creationTemplate string, ttl time.Duration) (Credential, string, error) {
	// Registered first so it runs last: after dropUserOnPanic and db.Close, it closes
	// what a driver panic left open (see ConnTracker).
	tracker := &ConnTracker{}
	defer tracker.ReleaseOnPanic()()
	db, err := openMySQLAdmin(ctx, adminDSN, e.allowPrivateNetwork, e.transport, tracker)
	if err != nil {
		return Credential{}, "", err
	}
	defer func() { _ = db.Close() }()

	suffix, err := randString(16)
	if err != nil {
		return Credential{}, "", err
	}
	user := "kx_dyn_" + suffix // 7+16 = 23 chars, within MySQL's 32-char limit
	if err := assertSafeUsername(user); err != nil {
		return Credential{}, "", err
	}
	password, err := randString(32)
	if err != nil {
		return Credential{}, "", err
	}

	ref := mysqlAccountRef(user)
	ports.ReportIssuedRole(ctx, user)
	// Armed before CREATE USER: a panic while reading its reply can follow a CREATE
	// the server already ran. user is fresh crypto/rand, so the DROP cannot hit an
	// account this call did not create.
	defer dropUserOnPanic(ctx, db, ref)()
	if _, err := db.ExecContext(ctx, fmt.Sprintf("CREATE USER %s IDENTIFIED BY '%s'", ref, password)); err != nil { //nolint:gosec // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query // NOSONAR -- ref passes assertSafeUsername([a-z0-9_]), password is quote-free randString
		return Credential{}, "", fmt.Errorf("create user: %w", err)
	}

	if tmpl := strings.TrimSpace(creationTemplate); tmpl != "" {
		// {{name}} → the full account reference, e.g. 'kx_dyn_xxx'@'%', so templates
		// read naturally: GRANT SELECT ON app.* TO {{name}};
		grant := strings.ReplaceAll(tmpl, "{{name}}", ref)
		if _, err := db.ExecContext(ctx, grant); err != nil { // NOSONAR -- grant is operator-authored (trusted config); ref passes assertSafeUsername
			// Don't leak a half-provisioned account if the template fails.
			_, _ = db.ExecContext(ctx, fmt.Sprintf("DROP USER IF EXISTS %s", ref)) //nolint:gosec // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query // NOSONAR -- ref passes assertSafeUsername([a-z0-9_]@%)
			return Credential{}, "", fmt.Errorf("run creation template: %w", err)
		}
	}
	return Credential{Username: user, Password: password}, user, nil
}

// dropUserOnPanic returns Issue's deferred cleanup for a client-library panic after
// the account may exist (#4378). Contain (contain.go) turns the panic into
// *EngineClientPanicError one frame up, but no lease is written for a failed Issue,
// so nothing would ever revoke the account. It drops the account the way the
// template-failure path does and re-panics with the original value, so Contain still
// logs it redacted and returns the typed error. A second panic from the DROP itself
// (the connection may be the broken part) is dropped in favour of the first.
func dropUserOnPanic(ctx context.Context, db *sql.DB, ref string) func() {
	return func() {
		r := recover()
		if r == nil {
			return
		}
		func() {
			defer func() { _ = recover() }()
			_, _ = db.ExecContext(ctx, fmt.Sprintf("DROP USER IF EXISTS %s", ref)) //nolint:gosec // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query // NOSONAR -- ref passes assertSafeUsername([a-z0-9_]@%)
		}()
		panic(r)
	}
}

// Revoke kills the account's live sessions (best-effort), then drops it. DROP USER
// removes the account and all its privileges. roleName is the bare username.
func (e *MySQLEngine) Revoke(ctx context.Context, adminDSN, roleName string) error {
	if err := assertSafeUsername(roleName); err != nil {
		return err
	}
	// allowAllFiles, which Issue refuses, is removed instead (#3980). A tls setting
	// the transport policy refuses is replaced by verified TLS, not refused (#4374):
	// MySQL accounts have no native expiry, so a refused revoke leaves them live.
	cfg, removed, err := parseMySQLRevokeDSN(adminDSN)
	if err != nil {
		return err
	}
	var upgraded *dsn.TransportWeakness
	if w := mysqlTransportWeakness(cfg); w != nil && e.transport.refuses() {
		upgradeMySQLToVerified(cfg)
		upgraded = w
	} else if err := e.transport.check(w); err != nil {
		return err
	}
	tracker := &ConnTracker{}
	defer tracker.ReleaseOnPanic()()
	db, err := openMySQLConfigTracked(ctx, cfg, e.allowPrivateNetwork, tracker)
	if err != nil {
		return revokeTransportUpgradedError(upgraded, revokeStrippedError(removed, false, err))
	}
	defer func() { _ = db.Close() }()

	killUserConnections(ctx, db, roleName)
	if _, err := db.ExecContext(ctx, fmt.Sprintf("DROP USER IF EXISTS %s", mysqlAccountRef(roleName))); err != nil { //nolint:gosec // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query // NOSONAR -- roleName passes assertSafeUsername guard above
		return fmt.Errorf("drop user %s: %w", roleName, err)
	}
	return nil
}

// Renew is a no-op for MySQL: accounts carry no VALID UNTIL, so the renewed expiry
// is enforced entirely by the lease's updated ExpiresAt + the auto-revoke sweep.
func (e *MySQLEngine) Renew(_ context.Context, _, _ string, _ time.Time) error {
	return nil
}

// openMySQL opens and verifies a connection to the target using the admin
// DSN, pinning the dial to a re-validated target address unless
// allowPrivateNetwork opts out. Replaces a bare sql.Open("mysql", adminDSN):
// that path offers no hook to control the underlying TCP dial, and —
// critically — the actual connection it makes would otherwise re-resolve
// adminDSN's host independently of whatever check ran when the config was
// created or the DSN last decrypted, letting a DNS-rebinding attacker swap in
// a private/link-local address between the two resolutions.
// mysql.Config.DialFunc gives the same TLS behavior as sql.Open (TLS, when
// configured via the DSN's tls= param, verifies against the original
// hostname — DialFunc only controls the raw TCP dial beneath it) while
// pinning the raw connection to the specific address just validated.
//
// The transport policy is checked on the parsed config before any dial: a
// connection that does not verify the server certificate is refused unless the
// operator allowed insecure transport (sqlTransportPolicy).
func openMySQL(ctx context.Context, adminDSN string, allowPrivateNetwork bool, transport sqlTransportPolicy) (*sql.DB, error) {
	return openMySQLTracked(ctx, adminDSN, allowPrivateNetwork, transport, nil)
}

// openMySQLTracked is openMySQL with the dialed connections recorded in tracker (nil:
// not recorded), so the caller can close them if the driver panics.
func openMySQLTracked(ctx context.Context, adminDSN string, allowPrivateNetwork bool, transport sqlTransportPolicy, tracker *ConnTracker) (*sql.DB, error) {
	if err := dsn.CheckLocalFileOptions("mysql", adminDSN); err != nil {
		return nil, err
	}
	cfg, err := mysql.ParseDSN(adminDSN)
	if err != nil {
		return nil, fmt.Errorf("invalid mysql admin DSN: %w", MySQLDSNParseError(err))
	}
	if err := transport.check(mysqlTransportWeakness(cfg)); err != nil {
		return nil, err
	}
	return openMySQLConfigTracked(ctx, cfg, allowPrivateNetwork, tracker)
}

func openMySQLConfig(ctx context.Context, cfg *mysql.Config, allowPrivateNetwork bool) (*sql.DB, error) {
	return openMySQLConfigTracked(ctx, cfg, allowPrivateNetwork, nil)
}

// openMySQLConfigTracked opens the connection. When the driver panics in Ping the
// *sql.DB is not yet owned by the caller's defer; the caller owns tracker from before
// this call and closes the dialed connection as the panic unwinds (ConnTracker).
func openMySQLConfigTracked(ctx context.Context, cfg *mysql.Config, allowPrivateNetwork bool, tracker *ConnTracker) (*sql.DB, error) {
	// Belt and braces behind the textual check: whatever the parser made of the
	// DSN, never let the remote server request a local file (LOCAL INFILE).
	if cfg.AllowAllFiles {
		return nil, &dsn.ForbiddenOptionError{Backend: "mysql", Option: "allowallfiles"}
	}
	if !allowPrivateNetwork {
		cfg.DialFunc = (&netutil.Dialer{Disallow: netutil.IsPrivateOrLinkLocal, Resolve: dialResolve}).DialContext
	}
	// A hostile or intercepted server announces the result set's column count and
	// the driver sizes its column slice from it before reading any column packet;
	// refuse an absurd count on the wire. With TLS the guard terminates the driver's
	// session and verifies the server with cfg.TLS itself, see netutil/mysqlguard.go
	// and INV-NETUTIL-mysql-column-count.
	cfg.DialFunc, cfg.TLS = netutil.MySQLGuardDialerTLS(cfg.DialFunc, cfg.TLS, netutil.MySQLLimits{})
	cfg.DialFunc = tracker.Wrap(cfg.DialFunc)
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("invalid mysql admin DSN: %w", err)
	}
	db := sql.OpenDB(connector)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect to target: %w", err)
	}
	return db, nil
}

// killUserConnections terminates the account's active sessions so a revoke takes
// effect immediately. Best-effort: errors are ignored (the authoritative teardown
// is DROP USER). The user filter is parameterized.
func killUserConnections(ctx context.Context, db *sql.DB, user string) {
	rows, err := db.QueryContext(ctx, "SELECT id FROM information_schema.processlist WHERE user = ?", user)
	if err != nil {
		return
	}
	defer func() { _ = rows.Close() }()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		_, _ = db.ExecContext(ctx, fmt.Sprintf("KILL %d", id)) // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- id is an int64 rendered with %d
	}
}
