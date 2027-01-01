package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

type ServerConfig struct {
	HTTP      ServerInstanceConfig `yaml:"http"`
	GRPC      ServerInstanceConfig `yaml:"grpc"`
	AccessLog AccessLogConfig      `yaml:"access_log,omitempty"`
	Log       LogConfig            `yaml:"log,omitempty"`
	// Certificates is the one-identity-per-server certificate block (ADR-126).
	// Absent = the legacy http.tls / grpc.tls behaviour.
	Certificates CertificatesConfig `yaml:"certificates,omitempty"`
	// Admission is the per-replica in-flight limit of both listeners (ADR-142).
	Admission AdmissionConfig `yaml:"admission,omitempty"`
}

// Values of server.log.format.
const (
	LogFormatText = "text"
	LogFormatJSON = "json"
)

// LogConfig configures the server's log output format (not the audit trail).
type LogConfig struct {
	// Format is "" or "text" (default: the existing human-readable lines) or "json"
	// (one JSON object per line with ts, level, msg and, where known, request_id,
	// principal_type and route; see docs/operations/logging.md). Any other value is
	// rejected by Validate.
	Format string `yaml:"format,omitempty"`
}

// EffectiveFormat returns the format in effect: "text" when unset.
func (l LogConfig) EffectiveFormat() string {
	if l.Format == "" {
		return LogFormatText
	}
	return l.Format
}

func validateLogFormat(v string) error {
	switch v {
	case "", LogFormatText, LogFormatJSON:
		return nil
	}
	return fmt.Errorf("server.log.format: unknown value %q (want %q or %q)", v, LogFormatText, LogFormatJSON)
}

// Values of server.access_log.on_sink_stall.
const (
	// AccessLogOnSinkStallBlock (the default) makes a request wait when the
	// access-log queue is full because the log sink has stalled: no line is ever
	// lost, but every request stalls with the sink.
	AccessLogOnSinkStallBlock = "block"
	// AccessLogOnSinkStallDrop keeps serving when the sink stalls; lines past the
	// 1 MiB queue are dropped, counted, and reported.
	AccessLogOnSinkStallDrop = "drop"
)

// AccessLogConfig configures the HTTP access log (not the audit trail).
type AccessLogConfig struct {
	// OnSinkStall is what a request does when the access-log sink (stdout, a
	// pipe to a log collector) has stalled and the 1 MiB in-memory queue is full.
	//
	//   - "" or "block" (default): wait for the sink. No access-log line is ever
	//     lost; requests stall while the sink does.
	//   - "drop": keep serving secrets. Lines past the queue are dropped, counted
	//     (GET /api/v1/system/info security.access_log_dropped), and reported by a
	//     rate-limited warning plus a recovery line. The audit trail is unaffected:
	//     it is written separately and never dropped.
	//
	// Config file only, like the fast audit mode, since "drop" trades log
	// completeness for availability. Any other value is rejected by Validate.
	OnSinkStall string `yaml:"on_sink_stall,omitempty"`
}

// EffectiveOnSinkStall returns the mode in effect: "block" when unset.
func (a AccessLogConfig) EffectiveOnSinkStall() string {
	if a.OnSinkStall == "" {
		return AccessLogOnSinkStallBlock
	}
	return a.OnSinkStall
}

func validateAccessLogOnSinkStall(v string) error {
	switch v {
	case "", AccessLogOnSinkStallBlock, AccessLogOnSinkStallDrop:
		return nil
	}
	return fmt.Errorf("server.access_log.on_sink_stall: unknown value %q (want %q or %q)",
		v, AccessLogOnSinkStallBlock, AccessLogOnSinkStallDrop)
}

// DefaultBindHost is the listen address used when server.http.host /
// server.grpc.host is unset: loopback only. Reaching the server from another
// machine (a container, a Kubernetes pod, a LAN demo) is an explicit opt-in,
// e.g. host: "0.0.0.0". (#2939: the listeners used to bind all interfaces
// while the startup log claimed 127.0.0.1.)
const DefaultBindHost = "127.0.0.1"

type ServerInstanceConfig struct {
	Enabled bool `yaml:"enabled"`
	// Host is the address the listener binds to. Empty means DefaultBindHost
	// (loopback only). Use "0.0.0.0" or "::" to listen on all interfaces.
	Host             string    `yaml:"host"`
	Port             string    `yaml:"port"`
	ProtocolVersions []string  `yaml:"protocol_versions"`
	TLS              TLSConfig `yaml:"tls"`
	// TLSMode switches the TLS posture from the default (TLS 1.2 floor,
	// restricted to the forward-secret AEAD suites in hardenedCipherSuites /
	// tls.allowed_ciphers) to "strict": TLS 1.3 only, nothing below it ever
	// accepted. ADR-112 §3 (decided 2026-10-02): TLS 1.2 with modern ciphers
	// stays compliant, not an insecure_ opt-out — NIST SP 800-52 Rev. 2
	// requires servers to support both 1.2 and 1.3, BSI TR-02102-2 prefers
	// 1.3 while planning 1.2's phase-out, and OT/legacy clients still need
	// 1.2 — so "strict" is an explicit UPGRADE an operator opts INTO, not a
	// downgrade to warn about. Empty ("") = the default (1.2 floor); any
	// other value is rejected at Validate() time. See applyTLSHardening
	// (server/main.go, server/grpc/server.go) for where this is wired in.
	TLSMode           string          `yaml:"tls_mode,omitempty"`
	RateLimit         RateLimitConfig `yaml:"ratelimit"`
	SwaggerEnabled    bool            `yaml:"swagger_enabled,omitempty"`
	ReflectionEnabled bool            `yaml:"reflection_enabled,omitempty"`
	// MaxRequestBodyBytes caps each request body to mitigate memory-exhaustion DoS from
	// an oversized payload. 0 uses a generous default (10 MiB — well above any normal
	// JSON request); a negative value disables the cap (for endpoints that legitimately
	// accept very large bodies).
	MaxRequestBodyBytes int64 `yaml:"max_request_body_bytes,omitempty"`
	// TrustedProxies is the set of reverse-proxy/load-balancer source addresses (CIDRs
	// or bare IPs) whose X-Forwarded-For / X-Real-IP header is honored when deriving the
	// client IP. When empty, those headers are IGNORED and the real TCP peer is used —
	// so a client cannot spoof its source IP (which would otherwise defeat the per-IP
	// login/MFA rate limiter) unless it actually connects from a trusted proxy. Set this
	// to your ingress/LB CIDR(s) when running behind a proxy. (HTTP only.)
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`
	// HSTSPreload adds the "preload" directive to the Strict-Transport-Security header
	// (sent when this listener serves TLS, or a trusted proxy reports
	// X-Forwarded-Proto: https). Off by default: submitting a domain to the browser
	// preload lists covers every subdomain and is slow to undo, so only the domain's
	// owner opts in. (HTTP only.)
	HSTSPreload bool `yaml:"hsts_preload,omitempty"`
	// Web dashboard specific settings (HTTP only)
	WebAssetsPath  string   `yaml:"web_assets_path,omitempty"`
	AllowedOrigins []string `yaml:"allowed_origins,omitempty"`
	Domain         string   `yaml:"domain,omitempty"`
	// MetricsToken, when non-empty, requires callers to present a matching
	// "Authorization: Bearer <token>" header to reach GET /metrics. When empty
	// (the default) /metrics is unauthenticated — restrict network access at the
	// perimeter. Set this to a long random token for any internet-facing deployment.
	MetricsToken string `yaml:"metrics_token,omitempty"`
	// MetricsTokenFile names a file holding the metrics token instead (same rules
	// as a KEYORIX_*_FILE secret file: regular file, one trailing newline
	// stripped, must not be empty, owner/group-readable only). `keyorix-server
	// admin init` generates one at 0600 and points both listeners at it. Setting
	// both metrics_token and metrics_token_file refuses to start.
	MetricsTokenFile string `yaml:"metrics_token_file,omitempty"`
	// Keepalive tunes server-side connection keepalive/idle-reclaim (#222/#435). GRPC
	// only — an authenticated credential holder can otherwise open many long-lived,
	// mostly-idle connections that the server has no way to detect and reclaim, a
	// slow-drip goroutine/fd exhaustion surface distinct from the per-principal
	// concurrency cap already applied to StreamAuditLogs.
	Keepalive GRPCKeepaliveConfig `yaml:"keepalive,omitempty"`
}

// GRPCKeepaliveConfig tunes the gRPC server's keepalive ping and enforcement policy
// (#222/#435). Every field is a Go duration string (e.g. "5m", "20s"); empty/unparseable
// values fall back to the documented default via the Get* accessors below.
type GRPCKeepaliveConfig struct {
	// Time is how long the server waits on an idle connection before sending a
	// keepalive ping to check it's still alive. Default 5m when unset/unparseable.
	Time string `yaml:"time,omitempty"`
	// Timeout is how long the server waits for a ping ack before closing the
	// connection as dead. Default 20s when unset/unparseable.
	Timeout string `yaml:"timeout,omitempty"`
	// MinTime is the minimum interval a client is allowed to send keepalive pings on;
	// a client pinging more often than this is judged abusive and sent GOAWAY
	// ENHANCE_YOUR_CALM. Default 5m when unset/unparseable.
	MinTime string `yaml:"min_time,omitempty"`
	// PermitWithoutStream, if true, lets a client send keepalive pings even with no
	// active RPC/stream open. No client in this codebase pings without an active
	// call (StreamAuditLogs keeps its stream open for the duration it needs pings),
	// so this defaults to false — rejecting streamless pings closes off a cheap
	// ping-flood vector from a valid credential holder that never opens an RPC.
	PermitWithoutStream bool `yaml:"permit_without_stream,omitempty"`
	// MaxConnectionAge is the maximum duration a connection may be kept open before
	// the server sends a GOAWAY and begins graceful shutdown of that connection.
	// Forces periodic reconnection so stream-slot-holding attacks (GRPC-008) cannot
	// pin audit-stream slots indefinitely. Default 1h when unset/unparseable.
	MaxConnectionAge string `yaml:"max_connection_age,omitempty"`
	// MaxConnectionAgeGrace is how long after MaxConnectionAge the server waits for
	// active RPCs to finish before force-closing. Default 30s when unset/unparseable.
	MaxConnectionAgeGrace string `yaml:"max_connection_age_grace,omitempty"`
	// MaxConnectionIdle closes a connection that has had no RPC in flight for this
	// long. Keepalive pings alone never reclaim it: a live client acks them, so an
	// authenticated caller could otherwise park idle connections until the server
	// runs out of descriptors. Default 15m when unset/unparseable.
	MaxConnectionIdle string `yaml:"max_connection_idle,omitempty"`
	// HandshakeTimeout bounds a new connection's TLS handshake plus HTTP/2 preface.
	// grpc-go's own default is 120s, which lets a client that opens TCP and sends
	// nothing hold a connection for two minutes. Default 10s when unset/unparseable.
	HandshakeTimeout string `yaml:"handshake_timeout,omitempty"`
}

// defaultGRPCKeepaliveTime/Timeout/MinTime are the server-side keepalive defaults
// applied when the operator hasn't configured server.grpc.keepalive.* (#222/#435).
const (
	defaultGRPCKeepaliveTime         = 5 * time.Minute
	defaultGRPCKeepaliveTimeout      = 20 * time.Second
	defaultGRPCKeepaliveMinTime      = 5 * time.Minute
	defaultGRPCMaxConnectionAge      = 1 * time.Hour
	defaultGRPCMaxConnectionAgeGrace = 30 * time.Second
	defaultGRPCMaxConnectionIdle     = 15 * time.Minute
	defaultGRPCHandshakeTimeout      = 10 * time.Second
)

// GetTime returns the idle-before-ping interval (default 5m).
func (c GRPCKeepaliveConfig) GetTime() time.Duration {
	return parseDurationDefault(c.Time, defaultGRPCKeepaliveTime)
}

// GetTimeout returns the ping-ack wait before the connection is closed as dead
// (default 20s).
func (c GRPCKeepaliveConfig) GetTimeout() time.Duration {
	return parseDurationDefault(c.Timeout, defaultGRPCKeepaliveTimeout)
}

// GetMinTime returns the minimum interval a client may send keepalive pings on
// before being treated as abusive (default 5m).
func (c GRPCKeepaliveConfig) GetMinTime() time.Duration {
	return parseDurationDefault(c.MinTime, defaultGRPCKeepaliveMinTime)
}

func (c GRPCKeepaliveConfig) GetMaxConnectionAge() time.Duration {
	return parseDurationDefault(c.MaxConnectionAge, defaultGRPCMaxConnectionAge)
}

func (c GRPCKeepaliveConfig) GetMaxConnectionAgeGrace() time.Duration {
	return parseDurationDefault(c.MaxConnectionAgeGrace, defaultGRPCMaxConnectionAgeGrace)
}

// GetMaxConnectionIdle returns how long a connection may sit with no RPC in flight
// before the server closes it (default 15m).
func (c GRPCKeepaliveConfig) GetMaxConnectionIdle() time.Duration {
	return parseDurationDefault(c.MaxConnectionIdle, defaultGRPCMaxConnectionIdle)
}

// GetHandshakeTimeout returns the bound on a new connection's TLS handshake and
// HTTP/2 preface (default 10s).
func (c GRPCKeepaliveConfig) GetHandshakeTimeout() time.Duration {
	return parseDurationDefault(c.HandshakeTimeout, defaultGRPCHandshakeTimeout)
}

// defaultMaxRequestBodyBytes is the request-body cap when none is configured.
const defaultMaxRequestBodyBytes = 10 << 20 // 10 MiB

// ResolveMetricsToken returns the token GET /metrics requires: metrics_token, or
// the contents of metrics_token_file. "" with a nil error means no token is
// configured. Both set, or an unreadable/empty file, is an error, and the
// caller must not fall back to serving /metrics unauthenticated:
// Config.Validate refuses to start on it.
func (s ServerInstanceConfig) ResolveMetricsToken() (string, error) {
	switch {
	case s.MetricsToken != "" && s.MetricsTokenFile != "":
		return "", fmt.Errorf("both metrics_token and metrics_token_file are set; set exactly one")
	case s.MetricsTokenFile != "":
		v, err := secretenv.ReadFile(s.MetricsTokenFile)
		if err != nil {
			return "", secretenv.NewFileError("metrics_token_file", s.MetricsTokenFile, err)
		}
		return v, nil
	}
	return s.MetricsToken, nil
}

// metricsTokenMissing reports whether either listener serves /metrics without a
// token. An unresolvable metrics_token_file counts as missing (fail closed).
func (c *Config) metricsTokenMissing() bool {
	for _, s := range []ServerInstanceConfig{c.Server.HTTP, c.Server.GRPC} {
		if tok, err := s.ResolveMetricsToken(); err != nil || tok == "" {
			return true
		}
	}
	return false
}

// EffectiveMaxRequestBodyBytes returns the request-body cap to enforce: the configured
// value, or a 10 MiB default when unset (0). A negative value is returned as-is and
// disables the cap at the middleware.
func (s ServerInstanceConfig) EffectiveMaxRequestBodyBytes() int64 {
	if s.MaxRequestBodyBytes == 0 {
		return defaultMaxRequestBodyBytes
	}
	return s.MaxRequestBodyBytes
}

// ErrGRPCAutoCertUnsupported refuses server.grpc.tls.auto_cert: true. ACME
// (autocert) is wired only for the HTTP listener; on gRPC the flag used to build
// a TLS config with no certificate, so the server started and every handshake
// failed. Config.Validate returns it, and server/grpc's NewServer refuses the
// same flag for a caller that skipped Validate.
var ErrGRPCAutoCertUnsupported = errors.New("server.grpc.tls.auto_cert: true is not supported: " +
	"automatic (ACME) certificates are only available for the HTTP listener (server.http.tls.auto_cert). " +
	"Remove server.grpc.tls.auto_cert and set server.grpc.tls.cert_file and key_file, " +
	"or terminate gRPC TLS at a proxy")

type TLSConfig struct {
	Enabled  bool     `yaml:"enabled"`
	AutoCert bool     `yaml:"auto_cert,omitempty"`
	Domains  []string `yaml:"domains,omitempty"`
	// CertCacheDir is the directory autocert uses to persist ACME certificates
	// between restarts. Defaults to "certs" (relative to the working directory).
	// Use an absolute path in production to avoid ambiguity. The directory is
	// created with mode 0700 (owner-only) on startup if it does not exist.
	CertCacheDir string `yaml:"cert_cache_dir,omitempty"`
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	// AllowedCiphers optionally restricts the TLS 1.2 cipher suites offered to
	// SecureCipherSuiteNames' names (e.g. "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384").
	// Left empty/unset, the caller's own hardcoded secure AEAD-only default applies
	// unchanged (see ResolveCipherSuites, and server/main.go's + server/grpc/server.go's
	// applyTLSHardening, which wire this in — #333). Any name outside
	// SecureCipherSuiteNames — including weak/deprecated suites (RC4, 3DES, CBC-mode)
	// and TLS 1.3 suite names, which don't apply to CipherSuites at all — is rejected
	// at startup rather than silently ignored or accepted.
	AllowedCiphers []string `yaml:"allowed_ciphers"`
}

// RateLimitConfig is the per-principal request budget of one listener
// (server.http.ratelimit / server.grpc.ratelimit). Load resolves an absent
// block to the Default*RateLimit values below, enabled; an explicit
// `enabled: false` turns the limiter off.
type RateLimitConfig struct {
	Enabled           bool `yaml:"enabled"`
	RequestsPerSecond int  `yaml:"requests_per_second"`
	Burst             int  `yaml:"burst"`
}

// The per-principal budgets Load applies when server.http.ratelimit /
// server.grpc.ratelimit keys are absent. They equal the Helm secureBaseline
// profile's values. The limiter is per replica, in memory: N replicas allow N
// times the budget.
const (
	DefaultHTTPRateLimitRequestsPerSecond = 50
	DefaultHTTPRateLimitBurst             = 100
	DefaultGRPCRateLimitRequestsPerSecond = 25
	DefaultGRPCRateLimitBurst             = 50
)

// applyRateLimitDefaults resolves server.{http,grpc}.ratelimit against the keys
// the file actually wrote (explicit, from explicitlySetPathsIn): an absent
// `enabled` is on; absent numbers take the defaults. A file that sets
// requests_per_second but not burst keeps burst 0, which the limiters read as
// "burst = requests_per_second" (the behaviour before the default flip). A
// written non-positive number on an enabled limiter is a boot error.
func applyRateLimitDefaults(cfg *Config, explicit map[string]bool) error {
	for _, l := range []struct {
		prefix     string
		rl         *RateLimitConfig
		rps, burst int
	}{
		{"server.http.ratelimit", &cfg.Server.HTTP.RateLimit, DefaultHTTPRateLimitRequestsPerSecond, DefaultHTTPRateLimitBurst},
		{"server.grpc.ratelimit", &cfg.Server.GRPC.RateLimit, DefaultGRPCRateLimitRequestsPerSecond, DefaultGRPCRateLimitBurst},
	} {
		if !explicit[l.prefix+".enabled"] {
			l.rl.Enabled = true
		}
		if !explicit[l.prefix+".requests_per_second"] && !explicit[l.prefix+".burst"] {
			l.rl.RequestsPerSecond, l.rl.Burst = l.rps, l.burst
		} else if !explicit[l.prefix+".requests_per_second"] {
			l.rl.RequestsPerSecond = l.rps
		}
		if !l.rl.Enabled {
			continue
		}
		if explicit[l.prefix+".requests_per_second"] && l.rl.RequestsPerSecond <= 0 {
			return nonPositiveRateLimitError(l.prefix+".requests_per_second", l.prefix, l.rl.RequestsPerSecond)
		}
		if explicit[l.prefix+".burst"] && l.rl.Burst <= 0 {
			return nonPositiveRateLimitError(l.prefix+".burst", l.prefix, l.rl.Burst)
		}
	}
	return nil
}

func nonPositiveRateLimitError(key, prefix string, got int) error {
	return fmt.Errorf("%s must be a positive integer (got %d); to turn the per-principal limiter off set %s.enabled: false", key, got, prefix)
}

// validateRateLimitSection refuses an enabled limiter without a positive rate
// (or with a negative burst), for configs built in code rather than by Load.
func validateRateLimitSection(c *Config) error {
	for _, l := range []struct {
		prefix string
		rl     RateLimitConfig
	}{
		{"server.http.ratelimit", c.Server.HTTP.RateLimit},
		{"server.grpc.ratelimit", c.Server.GRPC.RateLimit},
	} {
		if !l.rl.Enabled {
			continue
		}
		if l.rl.RequestsPerSecond <= 0 {
			return nonPositiveRateLimitError(l.prefix+".requests_per_second", l.prefix, l.rl.RequestsPerSecond)
		}
		if l.rl.Burst < 0 {
			return nonPositiveRateLimitError(l.prefix+".burst", l.prefix, l.rl.Burst)
		}
	}
	return nil
}

// BindHost returns the host the listener binds to: Host, or DefaultBindHost
// when unset.
func (s ServerInstanceConfig) BindHost() string {
	if s.Host == "" {
		return DefaultBindHost
	}
	return s.Host
}

// ListenAddr returns the host:port the listener binds to (IPv6-safe).
func (s ServerInstanceConfig) ListenAddr() string {
	return net.JoinHostPort(s.BindHost(), s.Port)
}

func validateBindHost(field, host string) error {
	if host == "" || net.ParseIP(host) != nil || host == "localhost" {
		return nil
	}
	// The rejected value is deliberately not echoed: ${VAR} expansion can put an
	// env-sourced secret into host, and error text reaches logs.
	return fmt.Errorf("%s is not an IP address (use 127.0.0.1, 0.0.0.0, ::1, :: or a specific interface IP)", field)
}

// validateAllowedOrigins rejects a misconfigured CORS allowlist (server.http.
// allowed_origins) at startup rather than letting it sit silently until it's
// proven wrong in the field. A bare "*" — which matches every origin — must not
// be configurable here, nor a '*' inside an entry (a go-chi/cors pattern such as
// https://*.example.com): the caller must list explicit origins. Every entry must
// also be a well-formed origin: an http(s) scheme, a host, and nothing else (no
// path, query, fragment, userinfo, or trailing slash) — the exact shape
// Access-Control-Allow-Origin expects an Origin header to have.
func validateAllowedOrigins(origins []string) error {
	for _, o := range origins {
		if o == "*" {
			return fmt.Errorf("server.http.allowed_origins must not contain \"*\" — list explicit origins (e.g. https://app.example.com); a wildcard origin defeats the CORS allowlist")
		}
		u, err := url.Parse(o)
		if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("server.http.allowed_origins entry %q is not a valid origin (expected scheme://host[:port], e.g. https://app.example.com)", o)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("server.http.allowed_origins entry %q must use http or https", o)
		}
		// go-chi/cors treats a '*' anywhere in an entry as a wildcard, so "https://*"
		// grants every https origin a credentialed response (the effect the bare "*"
		// ban exists to prevent) and "https://*.example.com" turns the exact-origin
		// list into a subdomain pattern (#4382).
		if strings.Contains(o, "*") {
			return fmt.Errorf("server.http.allowed_origins entry %q must not contain \"*\" — list each origin explicitly; a wildcard pattern defeats the CORS allowlist", o)
		}
	}
	return nil
}

// validateServerSection checks server.http / server.grpc: TLS modes, log formats, bind hosts, ports,
// ciphers, CORS origins and TLS material (Validate step).
func validateServerSection(c *Config) error {
	if err := validateTLSMode("server.http.tls_mode", c.Server.HTTP.TLSMode); err != nil {
		return err
	}
	if err := validateTLSMode("server.grpc.tls_mode", c.Server.GRPC.TLSMode); err != nil {
		return err
	}
	if err := validateLogFormat(c.Server.Log.Format); err != nil {
		return err
	}
	if err := validateAccessLogOnSinkStall(c.Server.AccessLog.OnSinkStall); err != nil {
		return err
	}
	if err := validateBindHost("server.http.host", c.Server.HTTP.Host); err != nil {
		return err
	}
	if err := validateBindHost("server.grpc.host", c.Server.GRPC.Host); err != nil {
		return err
	}
	if c.Server.HTTP.Enabled && c.Server.HTTP.Port == "" {
		return fmt.Errorf("HTTP server is enabled but no port is specified")
	}

	if c.Server.GRPC.Enabled && c.Server.GRPC.Port == "" {
		return fmt.Errorf("gRPC server is enabled but no port is specified")
	}

	// A misspelled or weak tls.allowed_ciphers name is a config error: refuse it here,
	// with the other config errors, not after start-up lines that read as readiness
	// ("Startup validation passed", "HTTP server will bind ...") (BOOT-REFUSALS-1 item 8).
	for _, l := range []struct {
		name string
		inst ServerInstanceConfig
	}{{"server.http", c.Server.HTTP}, {"server.grpc", c.Server.GRPC}} {
		if !l.inst.Enabled {
			continue
		}
		if _, err := l.inst.TLS.ResolveCipherSuites(nil); err != nil {
			return fmt.Errorf("%s.%w", l.name, err)
		}
	}

	if err := validateAllowedOrigins(c.Server.HTTP.AllowedOrigins); err != nil {
		return err
	}
	// With allowed_origins empty, the CORS allowlist defaults to https://<domain>
	// (server/http/router.go getAllowedOrigins), so a '*' here is the same
	// credentialed wildcard pattern validateAllowedOrigins refuses (#4382 sibling).
	if strings.Contains(c.Server.HTTP.Domain, "*") {
		return fmt.Errorf("server.http.domain must not contain \"*\" — it is the default CORS origin (https://<domain>); a wildcard pattern defeats the CORS allowlist")
	}

	if err := validateAutoCertForProfile(c, airgapProfile); err != nil {
		return err
	}

	// Under source private-ca the listeners' certificate comes from the CA, not
	// from cert_file/key_file (validatePrivateCAListeners); under source acme
	// from the ACME source (validateACMEListeners).
	privateCA := c.Server.Certificates.Source == CertSourcePrivateCA || c.Server.Certificates.Source == CertSourceACME
	if c.Server.HTTP.TLS.Enabled && !privateCA {
		if c.Server.HTTP.TLS.AutoCert {
			if len(c.Server.HTTP.TLS.Domains) == 0 {
				return fmt.Errorf("autocert is enabled but no domains are specified")
			}
		} else {
			if c.Server.HTTP.TLS.CertFile == "" || c.Server.HTTP.TLS.KeyFile == "" {
				return fmt.Errorf("TLS is enabled but cert_file or key_file is missing")
			}
		}
	}

	// gRPC has no ACME integration: auto_cert would build a TLS config with no
	// certificate, so every handshake fails while start-up succeeds (a silent
	// outage). Refused whether or not tls.enabled is set: with it unset the
	// listener used to serve plaintext to an operator who had asked for
	// certificates (AUTH-2 item 3).
	if c.Server.GRPC.TLS.AutoCert {
		return ErrGRPCAutoCertUnsupported
	}
	if c.Server.GRPC.TLS.Enabled && !privateCA {
		if c.Server.GRPC.TLS.CertFile == "" || c.Server.GRPC.TLS.KeyFile == "" {
			return fmt.Errorf("gRPC TLS is enabled but cert_file or key_file is missing")
		}
	}
	return nil
}

// AdmissionConfig is server.admission (ADR-142): one limit on the authenticated
// API requests a replica works on at once, shared by the HTTP and gRPC
// listeners. Off unless enabled; the default turns on only with a measured
// per-dialect max_in_flight (ADR-142 implementation PR 5), so until then an
// operator who enables it must set max_in_flight.
type AdmissionConfig struct {
	// Enabled turns the limit on. Off (the zero value) behaves exactly as before.
	Enabled bool `yaml:"enabled"`
	// MaxInFlight is how many admitted requests run at once; the narrowing and
	// emergency classes are not counted. Required when Enabled.
	MaxInFlight int `yaml:"max_in_flight"`
	// MaxWait is how long a request over the limit waits for a slot ("500ms").
	// Empty = DefaultAdmissionMaxWait; above MaxAdmissionMaxWait is refused.
	MaxWait string `yaml:"max_wait"`
	// MaxWaiting is how many requests may wait at once; the next is refused
	// without waiting. 0 = MaxInFlight.
	MaxWaiting int `yaml:"max_waiting"`
	// ExportMaxInFlight is the export sub-limit. 0 = MaxInFlight/16, at least 2
	// (never above MaxInFlight).
	ExportMaxInFlight int `yaml:"export_max_in_flight"`
	// RetryAfterSeconds is the Retry-After of a refusal. 0 = DefaultAdmissionRetryAfterSeconds.
	RetryAfterSeconds int `yaml:"retry_after_seconds"`
}

const (
	// DefaultAdmissionMaxWait is the wait for a slot when server.admission.max_wait is unset.
	DefaultAdmissionMaxWait = 500 * time.Millisecond
	// MaxAdmissionMaxWait bounds server.admission.max_wait: the wait counts against
	// the 60 s request deadline and must stay far below it.
	MaxAdmissionMaxWait = 5 * time.Second
	// DefaultAdmissionRetryAfterSeconds is the Retry-After when retry_after_seconds is unset.
	DefaultAdmissionRetryAfterSeconds = 2
)

// GetMaxWait returns the wait for a slot: MaxWait, or DefaultAdmissionMaxWait
// when it is unset or unparsable (validateAdmissionSection refuses the latter).
func (a AdmissionConfig) GetMaxWait() time.Duration {
	if d, err := time.ParseDuration(a.MaxWait); err == nil && d > 0 {
		return d
	}
	return DefaultAdmissionMaxWait
}

// GetMaxWaiting returns how many requests may wait at once.
func (a AdmissionConfig) GetMaxWaiting() int {
	if a.MaxWaiting > 0 {
		return a.MaxWaiting
	}
	return a.MaxInFlight
}

// GetExportMaxInFlight returns the export sub-limit.
func (a AdmissionConfig) GetExportMaxInFlight() int {
	if a.ExportMaxInFlight > 0 {
		return a.ExportMaxInFlight
	}
	return min(max(a.MaxInFlight/16, 2), a.MaxInFlight)
}

// GetRetryAfterSeconds returns the Retry-After value of a refusal.
func (a AdmissionConfig) GetRetryAfterSeconds() int {
	if a.RetryAfterSeconds > 0 {
		return a.RetryAfterSeconds
	}
	return DefaultAdmissionRetryAfterSeconds
}

// validateAdmissionSection stops the boot on an enabled limit the server could
// not apply as written. A disabled block is not checked: it does nothing.
func validateAdmissionSection(c *Config) error {
	a := c.Server.Admission
	if !a.Enabled {
		return nil
	}
	if a.MaxInFlight <= 0 {
		return fmt.Errorf("server.admission.max_in_flight must be a positive integer when server.admission.enabled is true (got %d); it has no default yet, set it or set server.admission.enabled: false", a.MaxInFlight)
	}
	if a.MaxWait != "" {
		d, err := time.ParseDuration(a.MaxWait)
		if err != nil || d <= 0 || d > MaxAdmissionMaxWait {
			return fmt.Errorf("server.admission.max_wait %q must be a positive duration of at most %s such as \"500ms\"; unset it for the default (%s)", a.MaxWait, MaxAdmissionMaxWait, DefaultAdmissionMaxWait)
		}
	}
	for _, n := range []struct {
		key string
		v   int
	}{
		{"server.admission.max_waiting", a.MaxWaiting},
		{"server.admission.export_max_in_flight", a.ExportMaxInFlight},
		{"server.admission.retry_after_seconds", a.RetryAfterSeconds},
	} {
		if n.v < 0 {
			return fmt.Errorf("%s must not be negative (got %d); unset it for the default", n.key, n.v)
		}
	}
	if a.ExportMaxInFlight > a.MaxInFlight {
		return fmt.Errorf("server.admission.export_max_in_flight (%d) must not exceed server.admission.max_in_flight (%d)", a.ExportMaxInFlight, a.MaxInFlight)
	}
	return nil
}
