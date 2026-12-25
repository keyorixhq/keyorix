package dynamic

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/netutil"
)

// RedisEngine mints short-lived Redis ACL users on the target and drops them on
// revoke. Like MySQL and MongoDB (and unlike PostgreSQL's VALID UNTIL), Redis ACL
// users carry no built-in expiry, so a lease's TTL is enforced solely by the
// dynamic-secrets auto-revoke sweeper (ADR-035) — the sweeper must be enabled for
// Redis credentials to expire; the `ACL DELUSER` at revoke is the authoritative
// teardown either way.
//
// adminDSN is a Redis connection URI ("redis://:adminpass@host:6379/0", or
// "rediss://…" for TLS) for a user that holds the `+acl` command. The creation
// template is operator-authored ACL rule tokens applied to the new user, e.g.
//
//	~app:* +@read +@write
//	allkeys +@all
//
// The generated username and password are passed to `ACL SETUSER` as DISCRETE
// command arguments (RESP bulk strings), never string-interpolated, so the
// credential can never be parsed as an ACL token — injection is structurally
// impossible. The ACL rule tokens are the operator-authored trust boundary (the
// analogue of the SQL creation_template / Mongo role spec).
type RedisEngine struct {
	// allowPrivateNetwork mirrors dynamic_secrets.allow_private_network_targets
	// (see New). When false, every connection re-validates the resolved
	// target address and refuses a private/link-local one (G48).
	allowPrivateNetwork bool
	// allowInsecureTransport mirrors dynamic_secrets.allow_insecure_transport
	// (see New). When false, connectRedis refuses a connection that isn't
	// using TLS (rediss://), logging the exception when the operator has
	// explicitly set this true.
	allowInsecureTransport bool
}

func (e *RedisEngine) BackendType() string      { return "redis" }
func (e *RedisEngine) IsEphemeralBackend() bool { return false }

// RevokeInvalidatesCredential is always true: ACL DELUSER really removes the
// account, so a subsequent auth attempt with it fails immediately.
func (e *RedisEngine) RevokeInvalidatesCredential(_ string) bool { return true }

// SupportsNativeExpiry is false: Redis ACL users have no native expiry, so lease
// expiry is enforced only by the auto-revoke sweeper (which must be enabled).
func (e *RedisEngine) SupportsNativeExpiry() bool { return false }

// redisOpTimeout bounds connect/ping and each ACL command at issue/revoke time.
const redisOpTimeout = 10 * time.Second

// connectRedisAdmin opens Issue's admin connection. A variable so tests can hand Issue
// a client whose library panics (see openMySQLAdmin).
var connectRedisAdmin = connectRedisTracked

func (e *RedisEngine) Issue(ctx context.Context, adminDSN, creationTemplate string, _ time.Duration) (Credential, string, error) {
	rules := parseRedisACLRules(creationTemplate)

	// Registered first so it runs last, after client.Close (see ConnTracker).
	tracker := &ConnTracker{}
	defer tracker.ReleaseOnPanic()()
	client, err := connectRedisAdmin(ctx, adminDSN, e.allowPrivateNetwork, e.allowInsecureTransport, tracker)
	if err != nil {
		return Credential{}, "", err
	}
	defer func() { _ = client.Close() }()

	suffix, err := randString(16)
	if err != nil {
		return Credential{}, "", err
	}
	user := "kx_dyn_" + suffix
	password, err := randString(32)
	if err != nil {
		return Credential{}, "", err
	}

	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()

	ports.ReportIssuedRole(ctx, user) // before the first write (see PostgresEngine.Issue)

	// ACL SETUSER <user> on >password <rules...>. Each element is a discrete arg —
	// the generated username/password are typed bulk strings, never concatenated
	// into a command, so they cannot break out into ACL tokens.
	args := make([]any, 0, len(rules)+5)
	args = append(args, "ACL", "SETUSER", user, "on", ">"+password)
	for _, r := range rules {
		args = append(args, r)
	}
	if err := client.Do(opCtx, args...).Err(); err != nil {
		return Credential{}, "", fmt.Errorf("create acl user: %w", err)
	}
	return Credential{Username: user, Password: password}, user, nil
}

// Revoke deletes the ACL user. roleName is the bare username.
func (e *RedisEngine) Revoke(ctx context.Context, adminDSN, roleName string) error {
	// Defense-in-depth: reject a tampered role name before any connection. (Redis
	// passes it as a discrete arg, so this is belt-and-suspenders, not the primary
	// injection guard — mirrors the SQL/Mongo engines.)
	if err := assertSafeUsername(roleName); err != nil {
		return err
	}
	// A skip_verify=true that Issue now refuses is dropped here instead, with
	// certificate verification kept on: ACL users have no native expiry, so a
	// refused revoke would leave them live on the target (same reasoning as the
	// MongoDB revoke, #3980).
	revokeDSN := adminDSN
	if !e.allowInsecureTransport {
		revokeDSN = redisDSNWithoutSkipVerify(adminDSN)
	}
	tracker := &ConnTracker{}
	defer tracker.ReleaseOnPanic()()
	client, err := connectRedisTracked(ctx, revokeDSN, e.allowPrivateNetwork, e.allowInsecureTransport, tracker)
	if err != nil {
		if _, refused := errors.AsType[*dsn.ForbiddenOptionError](err); refused || revokeDSN == adminDSN {
			return err
		}
		// Name the dropped option, so an operator reading revoke_failed knows
		// why a target with an untrusted certificate now fails the handshake.
		return fmt.Errorf("revoke ran without admin_dsn option skip_verify (the server certificate was verified): %w", err)
	}
	defer func() { _ = client.Close() }()

	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	// ACL DELUSER returns the count removed (0 if absent), so revoke is idempotent.
	if err := client.Do(opCtx, "ACL", "DELUSER", roleName).Err(); err != nil {
		return fmt.Errorf("delete acl user %s: %w", roleName, err)
	}
	return nil
}

// Renew is a no-op for Redis: ACL users carry no expiry, so the renewed lease
// expiry is enforced entirely by the auto-revoke sweep (as with MySQL/MongoDB).
func (e *RedisEngine) Renew(_ context.Context, _, _ string, _ time.Time) error {
	return nil
}

// parseRedisACLRules splits an operator's ACL creation template into the
// whitespace-separated rule tokens passed to ACL SETUSER (e.g. "~app:* +@read").
// An empty template yields no rules — a user that can authenticate but has no key
// or command permissions (almost always you want rules; this mirrors the Mongo
// empty-roles behaviour).
func parseRedisACLRules(template string) []string {
	return strings.Fields(template)
}

// connectRedis opens and verifies a connection to the target using the admin
// URI, pinning the dial to a re-validated target address unless
// allowPrivateNetwork opts out, and requiring TLS (rediss://) unless
// allowInsecureTransport opts out. Replaces bare redis.NewClient(opts): that
// path offers no hook to control the underlying TCP dial, and — critically —
// the actual connection it makes would otherwise re-resolve adminDSN's host
// independently of whatever check ran when the config was created or the DSN
// last decrypted, letting a DNS-rebinding attacker swap in a private/link-local
// address between the two resolutions (the same G48 gap Postgres/MySQL already
// close).
//
// A "unix://" admin DSN is refused outright: it names a local domain-socket
// path, not a network address, so there is no IP for the dial-time guard to
// validate at all — a different threat model (local filesystem access) this
// connector doesn't attempt to police. No dynamic-secret Redis config in this
// codebase (docs, tests, or shipped examples) uses unix://; grepped repo-wide
// before making this call.
func connectRedis(ctx context.Context, adminDSN string, allowPrivateNetwork, allowInsecureTransport bool) (*redis.Client, error) {
	return connectRedisTracked(ctx, adminDSN, allowPrivateNetwork, allowInsecureTransport, nil)
}

// connectRedisTracked is connectRedis with the dialed connections recorded in tracker
// (nil: not recorded), so the caller can close them if the client library panics.
func connectRedisTracked(ctx context.Context, adminDSN string, allowPrivateNetwork, allowInsecureTransport bool, tracker *ConnTracker) (*redis.Client, error) {
	opts, err := redis.ParseURL(adminDSN)
	if err != nil {
		// A reason class, never the parser's text (see RedisDSNParseError).
		return nil, fmt.Errorf("invalid redis admin URI: %w", RedisDSNParseError(err))
	}
	if err := netutil.RefuseScheme(opts.Network, "unix", "redis admin_dsn"); err != nil {
		return nil, err
	}
	// go-redis reads skip_verify=true from the DSN query and sets
	// InsecureSkipVerify, which would pass RequireTLS below while no certificate
	// is checked: a project admin could then undo the operator's transport
	// policy. Checked on the parsed options, not the DSN text, so every spelling
	// go-redis accepts is covered. Allowed only where the operator has opted
	// into insecure transport, and then logged like a plaintext connection.
	if opts.TLSConfig != nil && opts.TLSConfig.InsecureSkipVerify {
		if !allowInsecureTransport {
			return nil, &dsn.ForbiddenOptionError{
				Backend: "redis",
				Option:  "skip_verify",
				Reason:  "certificate verification cannot be turned off in an admin_dsn; remove skip_verify=true, or the operator can allow insecure transport",
			}
		}
		log.Printf("WARNING: redis admin_dsn %q has skip_verify=true: the server certificate is not verified; dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport is explicitly enabled", opts.Addr)
	}

	guard := netutil.Guard{AllowInsecureTransport: allowInsecureTransport, InsecureTransportKey: "dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport"}
	if !allowPrivateNetwork {
		guard.Dial = netutil.Dialer{Disallow: netutil.IsPrivateOrLinkLocal, Resolve: dialResolve}
	}
	if err := guard.RequireTLS(opts.TLSConfig != nil, "redis admin_dsn", opts.Addr); err != nil {
		return nil, err
	}
	if !allowPrivateNetwork {
		// go-redis's own default dialer (used when Options.Dialer is left
		// unset) layers TLS itself atop the raw dial; overriding Dialer here
		// (required to get the dial-time IP re-validation) takes over that
		// responsibility entirely, so RedisDialer replicates the same TLS
		// layering on top of the guarded dial rather than silently dropping
		// it for every rediss:// admin DSN. See RedisDialer's doc comment.
		opts.Dialer = guard.RedisDialer(opts.TLSConfig)
	}

	// Bound what a hostile or intercepted server can make this client allocate:
	// go-redis sizes buffers from announced RESP lengths and has no cap of its own.
	// Outermost dialer, so it reads plaintext RESP after any TLS layer. DialTimeout
	// is fixed up first because NewDialer reads it at dial time.
	if opts.DialTimeout == 0 {
		opts.DialTimeout = 5 * time.Second
	}
	if opts.Dialer == nil {
		opts.Dialer = redis.NewDialer(opts)
	}
	opts.Dialer = tracker.Wrap(netutil.RESPGuardDialer(opts.Dialer, netutil.RESPLimits{}))

	client := redis.NewClient(opts)
	pingCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	if err := client.Ping(pingCtx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("connect to target: %w", err)
	}
	return client, nil
}

// redisDSNWithoutSkipVerify returns adminDSN without its skip_verify query
// parameter, so a revoke connects with certificate verification on. A DSN that
// does not parse, or has no skip_verify, is returned unchanged.
func redisDSNWithoutSkipVerify(adminDSN string) string {
	u, err := url.Parse(adminDSN)
	if err != nil {
		return adminDSN
	}
	q := u.Query()
	if !q.Has("skip_verify") {
		return adminDSN
	}
	q.Del("skip_verify")
	u.RawQuery = q.Encode()
	return u.String()
}
