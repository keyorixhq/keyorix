// Package admin implements `keyorix-server admin <cmd>` (ADR-108 §B, PR 11):
// offline, host-side operations that need direct access to the database and
// key files on the server host, run as subcommands of the server binary
// rather than a third binary (the server binary already links core and
// storage). No admin command ever starts an HTTP or gRPC listener.
package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/hardening"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/serverguard"
	"github.com/keyorixhq/keyorix/internal/solewriter"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/version"
	"github.com/spf13/cobra"
	"gorm.io/gorm"
)

// adminActorType tags every audit event an admin command writes, so a reader
// can tell a host-side `keyorix-server admin` action apart from an ordinary
// "system" (scheduler/startup) event or a "user"/"machine_identity" one.
const adminActorType = corestorage.AuditAdminCLIType

var rootCmd = &cobra.Command{
	Use:   "admin",
	Short: "Host-side operations that need direct database and key-file access",
	Long: `keyorix-server admin -- operations that must not, or cannot, go through the
network API (ADR-108 §B): the server can't start, everyone is locked out, or
the operation needs the database to itself. These need shell access on the
server host, plus the database and key files -- owning the host is the
authority. No admin command starts an HTTP or gRPC listener.

'keyorix-server admin version' prints the build version, commit, build date and
Go version.`,
	SilenceUsage:  true,
	SilenceErrors: true,
}

var (
	configPathFlag string
	forceFlag      bool
)

// Seams for the lock-order test: acquireDatabaseLock must run the pooler check
// before it takes the lock.
var (
	refuseTransactionPooler = storage.RefuseUndeclaredTransactionPooler
	acquireExclusive        = serverguard.AcquireExclusive
)

func init() {
	rootCmd.PersistentFlags().StringVar(&configPathFlag, "config", "", "Path to config file (defaults to $KEYORIX_CONFIG_PATH or keyorix.yaml)")
	rootCmd.PersistentFlags().BoolVar(&forceFlag, "force", false, "Run even if a live server appears to be attached to this database")
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(validateCmd)
	rootCmd.AddCommand(auditCmd)
	rootCmd.AddCommand(diagnoseCmd)
	rootCmd.AddCommand(migrateCmd)
}

// applyMemoryHardening is hardening.ApplyMemoryHardening; a test seam.
var applyMemoryHardening = hardening.ApplyMemoryHardening

// Execute runs the admin command tree against args (os.Args[2:] -- the
// portion after "admin") and returns a process exit code.
//
// An error implementing exitCodeError (see audit_verify.go) carries its own
// specific code instead of the default 1 -- verify-audit's exit code is a
// documented, three-way verdict (0/1/2/3, design §6), not merely a
// success/failure bit.
func Execute(args []string) int {
	// `admin version` / `admin --version`: build info only. Answered before cobra and
	// before any config or database lock, so it works on a host with no config and
	// beside a running server. Not a cobra subcommand on purpose: the state-map
	// entrypoint key drops "admin", so a `version` subcommand here would collide with
	// the CLI's own `keyorix version` row.
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Print(version.Info())
		return 0
	}
	// The server's core-dump disable (ADR-098) before any subcommand runs: these
	// commands hold the passphrase, the KEK and the DEK (rotate, rotate-kek,
	// migrate-provider, backup, restore), and main.go dispatches here before its
	// own call. Fatal, as in the server.
	// ApplyMemoryHardening logs a timestamped status line; an admin command's
	// stderr is part of its report (verify-audit --json is decoded from it by
	// callers that merge the streams, and reports are compared byte for byte),
	// so only a failure is printed, below.
	logOut := log.Writer()
	log.SetOutput(io.Discard)
	err := applyMemoryHardening()
	log.SetOutput(logOut)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error: memory hardening:", err)
		return 1
	}
	rootCmd.SetArgs(args)
	log.SetOutput(&auditIndexLogFilter{w: logOut})
	defer log.SetOutput(logOut)
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		if ece, ok := errors.AsType[*exitCodeError](err); ok {
			return ece.code
		}
		return adminExitCode(err)
	}
	return 0
}

// ExitOperatorFix is the sysexits EX_CONFIG status the server exits with for a
// refusal that only an operator can fix (server/boot_exit.go's exitOperatorFix;
// TestAdminExitOperatorFixMatchesServer keeps the two numbers equal).
const ExitOperatorFix = 78

// adminExitCode is the exit status for a failed admin command that carries no
// exitCodeError. A PostgreSQL session_replication_role other than origin is
// refused by the same storage open the server runs at boot and exits 78 there
// too: waiting cannot help, only removing the setting does. The same holds for
// the retired api_clients/api_tokens tables still holding rows (#2541): the
// migration refuses until the operator deletes them. Everything else stays 1.
func adminExitCode(err error) int {
	if _, ok := errors.AsType[*storage.NonOriginReplicationRoleError](err); ok {
		return ExitOperatorFix
	}
	if _, ok := errors.AsType[*storage.LegacyServiceAccountRowsError](err); ok {
		return ExitOperatorFix
	}
	return 1
}

// loadConfig resolves and loads the config file the same way every other
// admin command does: --config (persistent flag), else
// config.ResolvedPath's own KEYORIX_CONFIG_PATH/keyorix.yaml resolution.
//
// Unlike internal/cli/common's CLI-side loaders, a blank storage.type IS
// defaulted to "local" here -- mirroring server/main.go's own
// #G-blank-storage-default boot behavior, not the CLI's. This package is
// part of the SERVER binary and operates on the same on-prem, no-`storage:`-
// block deployment shape the plain server boots against; a CLI command
// reached through a *different* binary is not this caller.
//
// A metrics_token_file that does not exist is not refused here (see
// withoutAbsentMetricsTokenFiles): no admin command serves /metrics, and a
// replacement host (docs/SELF_HOSTING.md) or a one-off restore container has the
// config before it has the secrets files. The server start path, `admin validate`
// and `admin diagnose` keep refusing it.
func loadConfig() (*config.Config, error) {
	cfg, err := config.Load(configPathFlag)
	if err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}
	if cfg.Storage.Type == "" {
		cfg.Storage.Type = "local"
	}
	// The same *_FILE permission policy the server applies at boot, so an admin
	// command fails early on a file the server would refuse to start with.
	if _, err := enforceSecretFilePermissionsOffline(cfg); err != nil {
		return nil, fmt.Errorf("secret file security: %w", err)
	}
	// server/main.go's boot path always calls this before touching storage;
	// admin commands never went through that path, so any storage call that
	// happens to localize an error message (e.g. GetUserByEmail's not-found
	// path) panics with "i18n not initialized" -- found via recover-admin's
	// own manual testing, the first admin command to reach such a call.
	// i18n.Initialize is sync.Once-guarded, so calling it here on every
	// admin command is a safe, idempotent no-op once it has succeeded.
	if err := i18n.Initialize(cfg); err != nil {
		return nil, fmt.Errorf("failed to initialize i18n: %w", err)
	}
	return cfg, nil
}

// withoutAbsentMetricsTokenFiles is the one decision point for "an offline admin
// command ignores a metrics_token_file that does not exist". It blanks each
// absent path on cfg and returns the function that puts the configured path back
// unchanged. Only absence is tolerated: a token file that exists is judged by
// the normal owner + mode rule, and every other secret file and config check is
// untouched.
func withoutAbsentMetricsTokenFiles(cfg *config.Config) (restore func()) {
	var restores []func()
	for _, inst := range []*config.ServerInstanceConfig{&cfg.Server.HTTP, &cfg.Server.GRPC} {
		path := inst.MetricsTokenFile
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			inst.MetricsTokenFile = ""
			restores = append(restores, func() { inst.MetricsTokenFile = path })
		}
	}
	return func() {
		for _, r := range restores {
			r()
		}
	}
}

// enforceSecretFilePermissionsOffline is cfg.EnforceSecretFilePermissions for a
// command that never serves /metrics.
func enforceSecretFilePermissionsOffline(cfg *config.Config) (bool, error) {
	defer withoutAbsentMetricsTokenFiles(cfg)()
	return cfg.EnforceSecretFilePermissions()
}

// validateConfigOffline is cfg.Validate (the schema/sanity validation the server
// runs at boot) for a command that never serves /metrics.
func validateConfigOffline(cfg *config.Config) error {
	defer withoutAbsentMetricsTokenFiles(cfg)()
	return cfg.Validate()
}

// keyDirLockHoldersSQL lists the backends holding or waiting for the
// server-presence lock (internal/serverguard, the single bigint key 872342)
// on this database only. A bigint advisory key shows in pg_locks as classid
// (high 32 bits, 0), objid (low 32 bits) and objsubid 1; matching objid alone
// also listed an unrelated two-int key (x, 872342) (objsubid 2) and the same
// key taken in another database of the cluster, either of which an operator
// could then terminate (#5328).
const keyDirLockHoldersSQL = "SELECT pid, granted, mode FROM pg_locks WHERE locktype = 'advisory' " +
	"AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) " +
	"AND classid = 0 AND objid = 872342 AND objsubid = 1"

// keyDirLockEmergencySQL is keyDirLockHoldersSQL plus the step an operator
// takes with its result, so they can tell live replicas from a stuck
// connection before terminating one.
const keyDirLockEmergencySQL = keyDirLockHoldersSQL + "; " +
	"then, only for a connection that is not a live replica, SELECT pg_terminate_backend(<pid>)"

// keyDirLockRecordedDatabase reports whether the database records a replica
// running with storage.encryption.key_dir_lock: database
// (config.KeyDirLockModeMetadataKey). It returns an error when the record
// cannot be read (the database cannot be opened, or the query fails, including
// on a schema without system_metadata); the caller refuses --force then: an
// unverified record must not let --force past the presence lock of replicas
// that may hold no key-directory lock. A missing row is a successful read.
func keyDirLockRecordedDatabase(cfg *config.Config) (bool, error) {
	// Only PostgreSQL deployments can run in this mode; opening anything else
	// here could create a database file as a side effect.
	if cfg.Storage.Type != "postgres" && cfg.Storage.Type != "postgresql" {
		return false, nil
	}
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		return false, fmt.Errorf("open the database: %w", err)
	}
	if sqlDB, e := db.DB(); e == nil {
		defer func() { _ = sqlDB.Close() }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var modes []string
	if err := db.WithContext(ctx).Raw(`SELECT value FROM system_metadata WHERE "key" = ?`, config.KeyDirLockModeMetadataKey).Scan(&modes).Error; err != nil {
		return false, fmt.Errorf("read system_metadata[%s]: %w", config.KeyDirLockModeMetadataKey, err)
	}
	return slices.Contains(modes, config.KeyDirLockDatabase), nil
}

// refuseForceUnderDatabaseKeyDirLock returns the --force refusal when this
// command's config or the database says the replicas run with
// key_dir_lock: database, or when the database's record cannot be read.
// lockErr is the failed lock attempt. nil means --force may go on.
func refuseForceUnderDatabaseKeyDirLock(cfg *config.Config, lockErr error) error {
	recorded := cfg.Storage.Encryption.KeyDirLockIsDatabase()
	if !recorded {
		var rerr error
		if recorded, rerr = keyDirLockRecordedDatabase(cfg); rerr != nil {
			return fmt.Errorf("could not acquire this database's exclusive lock (%v), and --force cannot override it: whether the replicas run with storage.encryption.key_dir_lock: database could not be verified (%v). Fix the database connection, or stop every replica first (scale to 0) and retry without --force", lockErr, rerr)
		}
	}
	if !recorded {
		return nil
	}
	return fmt.Errorf("could not acquire this database's exclusive lock (%v), and --force cannot override it with storage.encryption.key_dir_lock: database: running replicas hold no key-directory lock, so this lock is what keeps admin commands away from them. Stop every replica first (scale to 0); a lock left by a dead connection is released when PostgreSQL closes it (emergency SQL: %s)", lockErr, keyDirLockEmergencySQL)
}

// stoppedServerHint is appended to the held-lock refusal. Inside a container (a
// `docker compose exec` session, #2540) it names the Docker Compose sequence
// docs/SELF_HOSTING.md documents for running an admin command with the server
// stopped (`exec` runs inside the live backend, so it can never work). Anywhere
// else (a systemd or nohup binary install, #3524) there is no compose service to
// name, so the hint is generic.
func stoppedServerHint() string {
	if runningInContainer() {
		return "With Docker Compose, run admin commands in a throwaway container while the server is stopped:\n" +
			"  docker compose stop backend\n" +
			"  docker compose run --rm backend ./keyorix-server admin <command>\n" +
			"  docker compose start backend"
	}
	return "Run admin commands with the server stopped: stop the server (for example 'systemctl stop keyorix'), " +
		"run this command again, then start the server."
}

// runningInContainer reports whether this process runs in a Docker/Podman
// container that is not a Kubernetes pod (where a compose hint would be wrong).
// A var so tests can pin either answer.
var runningInContainer = func() bool {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return false
	}
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

// acquireDatabaseLock is the shared guard every admin command runs before
// doing anything, and HOLDS for its entire operation -- not merely a check
// released before the real work starts. A probe-then-release design leaves
// a window between the check and the work in which a server (or another
// admin command) could attach, which is exactly the race this guard exists
// to close: found in review before this package's first use ever merged.
//
// Callers MUST defer Release() on the returned lock (nil-safe) for every
// return path of their RunE, for as long as they touch the database.
//
// --force does not skip the acquisition attempt: it still tries to take the
// lock (so two well-behaved commands, one of them --forced, still serialize
// correctly against each other), and only proceeds unprotected -- with a
// printed warning -- if that attempt itself fails. Skipping the attempt
// entirely under --force would reopen the same race for the ONE case
// (another concurrent admin command, not a stuck lock) where taking it is
// still possible and still worth doing.
//
// See internal/serverguard's package doc for the underlying detection
// mechanism and its limits.
func acquireDatabaseLock(cfg *config.Config) (*serverguard.Exclusive, error) {
	lockBypass, lockBypassKind = "", ""
	// Before the lock, as the server does (server/main.go): behind an undeclared
	// transaction-mode pooler the session advisory lock would stay on a server
	// connection the pooler shares, and a refusal afterwards cannot release it.
	// --force does not apply: it overrides a held lock, not an unsafe pooler. A probe
	// that merely could not connect falls through; the lock attempt reports that
	// itself (#2362).
	if perr := refuseTransactionPooler(cfg); perr != nil && storage.IsUndeclaredTransactionPooler(perr) {
		return nil, perr
	}
	lock, err := acquireExclusive(cfg)
	if err != nil {
		if forceFlag {
			// key_dir_lock: database (docs/multi-replica-keys.md): live servers
			// hold no key-directory flock, so this lock is the only thing that
			// keeps an admin command (a DEK rotation, a restore) off the key
			// files and data that running replicas use. --force cannot drop it.
			// The mode comes from what the replicas recorded in the database, not
			// only from this command's own config: an admin config that lacks
			// key_dir_lock: database next to database-mode replicas must not
			// bypass the refusal. A record that cannot be read refuses as well
			// (fail closed): it may be the database-mode one.
			if ferr := refuseForceUnderDatabaseKeyDirLock(cfg, err); ferr != nil {
				return nil, ferr
			}
			// single_writer: --force never runs next to a single-writer server.
			// Its write fence would refuse this command's writes to the
			// security tables anyway; refusing up front keeps a forced command
			// from failing halfway. A failed check falls through: the fence
			// is still there.
			if live, pid, herr := solewriter.HolderLive(context.Background(), cfg); herr == nil && live {
				return nil, fmt.Errorf("a Keyorix server running with storage.database.single_writer holds this database (backend pid %d); --force cannot override it. Stop the server first (emergency SQL: %s)", pid, solewriter.EmergencySQL)
			}
			fmt.Printf("WARNING: could not acquire this database's exclusive lock (%v) — proceeding anyway because --force was given. A live server or another admin command may be concurrently using this database; this command is not protected against that race.\n", err)
			lockBypass = err.Error()
			lockBypassKind = lockBypassReason(serverguard.IsLockHeld(err))
			return nil, nil
		}
		// #2362: AcquireExclusive fails the same way whether a server genuinely holds the
		// lock OR the attempt couldn't even connect (e.g. a Postgres auth failure,
		// SQLSTATE 28P01) -- the latter was being misreported as "a server is using this
		// database", which is simply untrue: presence was never actually determined. Both
		// cases still fail closed (no lock acquired, command refuses to proceed without
		// --force); only the displayed reason differs.
		if serverguard.IsLockHeld(err) {
			// #2540: say HOW to stop it on the documented Docker Compose path. Operators
			// who copy an old `docker compose exec backend ... admin ...` line land here,
			// and the refusal itself is correct (the command needs the database to itself).
			return nil, fmt.Errorf("a Keyorix server (or another admin command) appears to be using this database (%v) — admin commands must not run concurrently with either; stop it first, or pass --force if you are certain this is safe.\n%s", err, stoppedServerHint())
		}
		// SQLite: the guard is the <database>.server.lock sidecar. An open
		// error on it (EACCES on a foreign-owned or 0000 file, a missing
		// directory it cannot create) is a file problem, not a database
		// connection (REVIEW-SERVERGUARD-RECOVERYKEY-1 F7). Postgres is left
		// out: its driver can return a path error too (an sslrootcert file),
		// and that one is a connection failure.
		var lockFileErr *fs.PathError
		if !isPostgresStorage(cfg) && errors.As(err, &lockFileErr) {
			return nil, fmt.Errorf("cannot open the server lock file: %s: %v — admin commands must not run concurrently with a server, and this file is how they tell; make it readable and writable by the user running this command (the same user the server runs as), or pass --force if you are certain no server is running", lockFileErr.Path, lockFileErr.Err)
		}
		return nil, fmt.Errorf("cannot connect to the database to check for a running server: %v — admin commands must not run concurrently with a server, but this could not be verified. Check storage.database (the DSN or host, port and credentials) and that the database is reachable from this host, then run the command again", err)
	}
	stopOnLostDatabaseLock(lock)
	return lock, nil
}

// withUsableStorage opens cfg's database via the same storage factory the
// server itself uses (which also applies any pending migration as a normal
// side effect of opening -- see internal/storage/factory.go's
// migrateDatabase, idempotent on an already-migrated database) and runs fn
// against it. Used by state-changing admin commands to write their audit
// event "where the DB is usable" (task requirement): a database that cannot
// even be opened is, by definition, not usable, and callers report that
// distinctly from the admin action's own success/failure rather than fail
// the whole command over it.
func withUsableStorage(cfg *config.Config, fn func(store corestorage.Storage) error) error {
	st, err := storage.NewStorageFactory().CreateStorage(cfg)
	if err != nil {
		return fmt.Errorf("database not usable: %w", err)
	}
	defer closeStorage(st)
	return fn(st)
}

// closeStorage releases a storage this command opened: on Postgres it stops the
// background integrity check CreateStorage started. A storage without Close is
// left alone.
func closeStorage(st corestorage.Storage) {
	if c, ok := st.(io.Closer); ok {
		_ = c.Close()
	}
}

// lockBypass is the failed lock attempt's error when --force let this command
// run without the exclusive database lock (acquireDatabaseLock), "" otherwise.
var lockBypass string

// lockBypassKind is what the audit note says instead of lockBypass: fixed wording chosen from
// the failure's kind. The acquisition error can quote a DSN fragment or a driver message, and
// an audit row is read by auditors and forwarded to SIEMs
// (INV-CORE-audit-description-no-external-error-text); the error itself stays in lockBypass,
// which only reaches the operator's console and refusal messages.
var lockBypassKind string

// withLockBypassNote appends to an audit description that the command ran
// under --force without the exclusive database lock, so the audit chain tells a
// forced, unguarded run from a guarded one (the WARNING went to stdout only).
// Every audit event an admin command writes goes through it.
func withLockBypassNote(description string) string {
	if lockBypass == "" {
		return description
	}
	return description + " -- run with --force WITHOUT the exclusive database lock (" + lockBypassNote() +
		"): a live server or another admin command may have used this database at the same time"
}

// lockBypassReason classifies a failed lock attempt for the audit note: held by a live
// server or admin command, or not acquirable for another reason (the cause is printed on the
// operator's console by the WARNING above its call).
func lockBypassReason(held bool) string {
	if held {
		return "the lock is held by a server or another admin command"
	}
	return "the lock could not be acquired; the cause is on the operator's console"
}

// lockBypassNote is lockBypassKind, or a fixed fallback when a caller set lockBypass without it.
func lockBypassNote() string {
	if lockBypassKind == "" {
		return "the lock was not held"
	}
	return lockBypassKind
}

// closeGormDB closes a raw *gorm.DB opened via storage.OpenGormDB. Best
// effort: a close failure on a short-lived CLI-style process is not worth
// failing an otherwise-successful command over.
func closeGormDB(db *gorm.DB) {
	if db == nil {
		return
	}
	if sqlDB, err := db.DB(); err == nil {
		_ = sqlDB.Close()
	}
}

// auditIndexNote is the one line an admin command prints while the audit list
// indexes are built (PILOT-WALK-6 F12). The storage open logs one
// "creating <index> CONCURRENTLY" and one "done" line per index through the
// std logger; read raw, they look like a failing DDL statement.
const auditIndexNote = "note: building the audit index; this is expected, it does not block writes and may take time on a large audit log\n"

var (
	auditIndexCreatingLine = regexp.MustCompile(`audit index build: creating \S+ CONCURRENTLY`)
	auditIndexDoneLine     = regexp.MustCompile(`audit index build: \S+ done in `)
)

// auditIndexLogFilter wraps the std logger's writer for an admin command. It
// replaces the per-index "creating ... CONCURRENTLY" lines with auditIndexNote
// (once) and drops the per-index "done" lines. Every other line, including a
// failure or an INVALID-index rebuild line, passes through unchanged. Only the
// CLI's printing changes; the build itself is untouched.
type auditIndexLogFilter struct {
	mu   sync.Mutex
	w    io.Writer
	told bool
}

func (f *auditIndexLogFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case auditIndexCreatingLine.Match(p):
		if !f.told {
			f.told = true
			if _, err := io.WriteString(f.w, auditIndexNote); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	case auditIndexDoneLine.Match(p):
		return len(p), nil
	}
	return f.w.Write(p)
}
