package main

import (
	"flag"
	"fmt"
	"io"
	"log"

	"github.com/keyorixhq/keyorix/internal/bootchecks"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/startup"
)

// checkTransportTLSPosture guards against silently serving credentials/secret values in
// cleartext. For each enabled listener without TLS it either fails closed (when
// security.require_transport_tls is set) or logs a prominent warning.
//
// It also fails closed when tls.allowed_ciphers names a cipher suite that isn't a
// recognized, secure TLS 1.2 suite (weak/deprecated suites like RC4/3DES/CBC-mode, or a
// plain typo) — allowed_ciphers is now genuinely wired into the HTTP and gRPC TLS
// builders (#333, applyTLSHardening in server/main.go and server/grpc/server.go), so a
// bad value here would otherwise only surface as a confusing runtime TLS handshake
// failure instead of a clear startup error.
//
// protocol_versions remains a separate, still-unwired tuning field (out of scope for
// #333 — the TLS 1.2 floor stays fixed in code) — it still only warns, not fails, so an
// operator isn't misled into thinking it took effect.
//
// With server.certificates.source: proxy a cleartext listener satisfies
// security.require_transport_tls (#5114, ADR-126 2.7): TLS ends at the proxy.
// servercert.ProxyCleartextSatisfiesRequireTLS holds the condition (shared with
// the posture report); it is met only as far as the peer filter enforces it,
// which is "answer loopback and server.http.trusted_proxies, close every other
// peer" on any bind address. The proxy-to-server hop is still cleartext. An
// empty, unparsable or too-wide trusted_proxies, and every other source, stays
// refused.
//
// For HTTP specifically, a cleartext listener commonly means "TLS is terminated by a
// reverse proxy in front of this" (the topology production.yaml/web-enabled.yaml
// document) — but server.http.trusted_proxies defaults to empty, which makes
// middleware.ClientIP ignore X-Forwarded-For/X-Real-IP and use the raw TCP peer address
// (the proxy's own IP, not the real client's) for every request. That silently breaks
// per-client rate limiting and audit logging, with no error, so warn whenever both hold:
// this is deliberately a warning, not a fail-closed check — an empty trusted_proxies is
// also the correct, safe setting for a listener that has NO proxy in front of it, and
// config alone can't tell the two cases apart.
func checkTransportTLSPosture(cfg *config.Config) error {
	require := cfg.Security.RequireTransportTLS
	check := func(name string, inst config.ServerInstanceConfig) error {
		if !inst.Enabled {
			return nil
		}
		// allowed_ciphers is honored now (#333) — validate it up front so a
		// misspelled/weak/deprecated cipher name fails closed at startup instead of
		// only surfacing when a client fails to negotiate a TLS connection.
		if _, err := inst.TLS.ResolveCipherSuites(nil); err != nil {
			return fmt.Errorf("%s %w", name, err)
		}
		// protocol_versions is parsed but still not wired into the TLS builders — warn
		// whenever it's set (TLS on or off) so an operator isn't misled into thinking it
		// took effect.
		if len(inst.ProtocolVersions) > 0 {
			log.Printf("WARNING: %s protocol_versions is set but NOT honored — the TLS 1.2 minimum is fixed in code.", name)
		}
		// tls.allowed_ciphers has no effect under tls_mode: strict (TLS 1.3 negotiates
		// its own, always-AEAD suite set — see applyTLSHardening) — warn so an operator
		// isn't misled into thinking a configured allowlist is still narrowing anything.
		if inst.TLSMode == config.TLSModeStrict && len(inst.TLS.AllowedCiphers) > 0 {
			log.Printf("WARNING: %s tls.allowed_ciphers is set but has no effect under tls_mode: strict (TLS 1.3 only).", name)
		}
		if inst.TLS.Enabled {
			return nil
		}
		if require {
			// Source proxy: TLS ends at the proxy and the peer filter answers only
			// loopback and trusted_proxies, so the cleartext listener meets the
			// requirement (#5114). Only as far as the filter enforces it: the
			// proxy-to-server hop stays cleartext. A trusted_proxies list the filter
			// cannot use stays refused.
			ok, err := servercert.ProxyCleartextSatisfiesRequireTLS(cfg)
			if err != nil {
				return fmt.Errorf("%s listener has no TLS and security.require_transport_tls is set: %w", name, err)
			}
			if ok {
				log.Printf("INFO: %s listener has no TLS: security.require_transport_tls is met by proxy mode (TLS ends at the proxy; only loopback and server.http.trusted_proxies are answered). The proxy-to-server hop is cleartext.", name)
				return nil
			}
			return fmt.Errorf("%s listener has no TLS but security.require_transport_tls is set: refusing to serve credentials/secrets in cleartext (enable tls or front it with a TLS-terminating proxy and unset the requirement)", name)
		}
		log.Printf("WARNING: %s listener is serving CLEARTEXT (no TLS) — bearer tokens and secret values are unencrypted. Front it with a TLS-terminating proxy, enable tls, or set security.require_transport_tls to fail closed.", name)
		if name == "HTTP" && len(inst.TrustedProxies) == 0 {
			log.Printf("WARNING: HTTP listener has TLS disabled and server.http.trusted_proxies is empty. If a reverse proxy terminates TLS in front of this listener (as the cleartext warning above implies), X-Forwarded-For/X-Real-IP are being IGNORED and every client IP resolves to the proxy's address — silently breaking per-client rate limiting and audit logging. Set trusted_proxies to your proxy's address/CIDR, or ignore this if the listener truly has no proxy in front of it.")
		}
		return nil
	}
	if err := check("HTTP", cfg.Server.HTTP); err != nil {
		return err
	}
	return check("gRPC", cfg.Server.GRPC)
}

// runStartupValidation runs internal/startup.ValidateStartup — the file-permission,
// encryption-key (DEK/salt existence + size), and database-reachability checks that were
// previously reachable ONLY via the manual `keyorix-server admin validate` CLI subcommand,
// despite that command's own help text and SYSTEM_SETUP.md/docs/CONFIGURATION.md claiming
// they run automatically on every boot (#330).
//
// Gated behind security.enable_file_permission_check — the flag these checks are
// documented under and the one production.yaml/web-enabled.yaml explicitly turn on.
// ADR-112 flips this flag's default to true (config.Load resolves an absent key to true,
// not Go's bool zero value) — enforceKeyFilePermissions below still runs unconditionally
// as the lighter-weight, always-on permission check it always was. When the flag is set,
// ValidateStartup itself decides warn-vs-fail-closed for a bad permission via
// insecure_allow_unsafe_file_permissions, and auto-fixes bad permissions when
// auto_fix_file_permissions is set (run first, before enforceKeyFilePermissions, so an
// auto-fix takes effect before that check re-inspects the same files) — any other failure
// (missing/undersized DEK or salt, unreachable local database) refuses to start, matching
// this being "the sole automated backstop for a world-readable master-key-material file."
//
// ADR-112 grace period: only an UPGRADED deployment that never explicitly set this key
// and has never yet booted clean under the check (EnableFilePermissionCheckUpgradeGrace,
// decided from the database by applyADR112UpgradeGrace) gets a start-up warning instead
// of an instant boot-blocking regression if ValidateStartup finds a problem. A fresh
// install with the implicit default is enforced from its first start. A deployment that
// explicitly set the key is unaffected: an explicit true keeps the strict ValidateStartup
// and fails closed exactly as before (including on missing key material), an explicit
// false still skips the whole check below exactly as before.
func runStartupValidation(cfg *config.Config) error {
	if !cfg.Security.EnableFilePermissionCheck {
		// #G37: unlike checkTransportTLSPosture's cleartext warning, this opt-out was
		// previously silent — an operator relying on the docs' claim that these checks
		// "run automatically" had no signal that they hadn't opted in. enforceKeyFilePermissions
		// (called separately, right after this) still runs unconditionally as the lighter-weight
		// backstop, so this is visibility only, not a behavior change.
		log.Printf("WARNING: security.enable_file_permission_check is false — the DEK/salt existence+size and database-reachability startup checks are SKIPPED. Set it true to enable them.")
		return nil
	}
	configPath := config.ResolvedPath("")
	// Server startup has no --fix flag; remediation is governed solely by the
	// config's Security.AutoFixFilePermissions field, as before.
	//
	// The TOLERANT variant is reachable ONLY through the ADR-112 grace period —
	// never for a deployment that set security.enable_file_permission_check
	// explicitly. That gate is the whole point, not a detail: the tolerance
	// treats "KEK salt AND wrapped DEK both missing" as a fresh install, so with
	// it in force a key volume that failed to mount is explained away as first
	// boot, this function returns nil, and initializeEncryption then GENERATES A
	// FRESH SALT AND DEK — over an existing, still-encrypted database whose real
	// key material is merely unmounted. Every value in it becomes permanently
	// unreadable, and the server reports a clean start while doing it.
	//
	// So the variant follows the same explicit/implicit split the err→warn
	// softening below already follows, and for the same reason: an operator who
	// wrote the key down asked for these checks, and "an explicit true keeps
	// failing closed exactly as before" is what this function's own doc comment
	// above promises. Guarded by
	// TestRunStartupValidation_ExplicitTrue_MissingKeyMaterial_RefusesToStart.
	validate := startup.ValidateStartup
	if cfg.Security.EnableFilePermissionCheckImplicitDefault {
		validate = startup.ValidateStartupTolerant
	}
	result, err := validate(configPath, false)
	if result != nil {
		for _, w := range result.Warnings {
			log.Printf("startup validation warning: %s", w)
		}
		for _, e := range result.Errors {
			log.Printf("startup validation error: %s", e)
		}
	}
	if err != nil {
		if cfg.Security.EnableFilePermissionCheckUpgradeGrace {
			adr112GraceSoftened.Store(true)
			log.Printf("WARNING: startup validation failed (%v) — ADR-112 grace period: this is an upgraded deployment and security.enable_file_permission_check was never set explicitly, so it continues instead of refusing to start. Fix the problem above, then set security.enable_file_permission_check: true explicitly to make this fail closed like a compliant deployment.", err)
			return nil
		}
		return err
	}
	// The boot is about to be refused for encryption off without its opt-out
	// (bootRefusals "encryption at rest"); announcing success first contradicts it.
	if cfg.Storage.Encryption.CheckAtRestOptOut() != nil {
		return nil
	}
	if result != nil {
		log.Print(result.PassSummary())
	}
	return nil
}

// enforceKeyFilePermissions is the boot-time key-material permission check; the
// policy itself is bootchecks.KeyFilePermissions (shared with `admin diagnose`),
// and this wrapper only records a grace-softened boot for recordADR112Markers.
func enforceKeyFilePermissions(cfg *config.Config) error {
	softened, err := bootchecks.KeyFilePermissions(cfg)
	if softened {
		adr112GraceSoftened.Store(true)
	}
	return err
}

// enforceSecretFilePermissions applies the key-material permission policy to the
// files named by *_FILE secret variables (secretenv.CheckPermissions: 0600/0400,
// plus group-read only for an orchestrator-owned file in a group the process
// holds). Key-material secrets (master password, KEK, Shamir shares) are refused
// unconditionally where they are read (secretenv.LookupChecked, no grace); this
// covers the rest, which follow the ADR-112 upgrade grace like the key files.
// Same warn-vs-refuse matrix as enforceKeyFilePermissions: refuse
// when security.enable_file_permission_check is on and
// allow_unsafe_file_permissions is off, otherwise warn.
//
// The policy itself lives in config.Config.EnforceSecretFilePermissions, shared
// with every `keyorix-server admin` command (admin.loadConfig); this wrapper
// only records a grace-softened boot.
func enforceSecretFilePermissions(cfg *config.Config) error {
	softened, err := cfg.EnforceSecretFilePermissions()
	if softened {
		adr112GraceSoftened.Store(true)
	}
	return err
}

// verifyKeyFileSetConsistency is the boot-time key-file-set consistency check
// (ADR-112, follow-up from #2400); the check itself is
// bootchecks.KeyFileSetConsistency, shared with `admin diagnose`.
func verifyKeyFileSetConsistency(cfg *config.Config) error {
	return bootchecks.KeyFileSetConsistency(cfg)
}

// exitUsage is the status for a command line this binary does not accept, the
// same one the flag package uses for an unknown flag.
const exitUsage = 2

// printCommandUsage lists how to run the binary: the plain server, the `admin`
// command tree (dispatched before flag parsing) and `--version` (handled before
// flag parsing too, so the flag package cannot list it).
func printCommandUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  keyorix-server [flags]          start the server
  keyorix-server admin <command>  offline administration (keyorix-server admin --help)
  keyorix-server --version        print the version, commit, build date and Go version
`)
}

// serverUsage is flag.Usage, shown by -h and after an unknown flag.
func serverUsage() {
	w := flag.CommandLine.Output()
	printCommandUsage(w)
	_, _ = fmt.Fprintln(w, "\nFlags:")
	flag.PrintDefaults()
}

// rejectPositionalArgs refuses a command line that carries words after the
// flags. The server has no subcommand besides `admin` (dispatched before flag
// parsing): without this, `keyorix-server version` booted a whole server and
// failed on its first dependency. Returns 0 when args is empty, else exitUsage
// after writing the reason and the usage to w.
func rejectPositionalArgs(args []string, w io.Writer) int {
	if len(args) == 0 {
		return 0
	}
	_, _ = fmt.Fprintf(w, "keyorix-server: unknown command %q\n", args[0])
	if args[0] == "version" {
		_, _ = fmt.Fprintln(w, "To print the version run `keyorix-server --version` (or `keyorix-server admin version`).")
	}
	_, _ = fmt.Fprintln(w)
	printCommandUsage(w)
	_, _ = fmt.Fprintln(w, "\nRun `keyorix-server -h` for the flags.")
	return exitUsage
}
