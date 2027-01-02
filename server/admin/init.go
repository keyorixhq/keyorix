package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/keyorixhq/keyorix/configs"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/securefiles"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// Ported near-verbatim from internal/cli/system/init.go's LOCAL-mode path
// (generateConfigFile/initializeEncryption/initializeDatabase) per ADR-108 §B1
// and docs/cli-split-inventory.md §7 PR 11 -- the remote-bootstrap branch
// (`system init --server ...`, POST /system/init) stays a CLI/API command; it
// talks to a server over the network and has no place in a host-side admin
// subcommand. This command never starts a listener.
var (
	initAll            bool
	initEncryptionOnly bool
	initDatabaseOnly   bool
	initLoggingOnly    bool
	initOverwrite      bool
	initDev            bool
	initSecureFiles    bool
	initTLSDNSNames    []string
	initStorageType    string
	initCerts          certFlags
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Create config, encryption keys, and the database on this host",
	Long: `Initialize the files a Keyorix server needs to start: the config file,
encryption key directories, and an empty database file. Never starts a
listener; run 'keyorix-server' (no subcommand) or 'keyorix-server admin
migrate' afterward.

The config is the secure baseline: 'admin validate --posture' reports zero
deviations on it (with --certificates proxy it reports the cleartext listener).
When init writes it, init also generates the files it references, without
printing their contents: a random /metrics token (secrets/metrics_token) and,
with --certificates self-signed, a self-signed TLS certificate and key
(certs/server.crt, certs/server.key), all 0600. Files that already exist are
kept. An existing config is never changed and nothing is generated for it.

How clients reach the server decides its certificate (ADR-126). On a terminal
init asks; otherwise choose with --certificates. With neither, init chooses
private-ca for localhost with the loopback bind, and the server refuses its
first start until it has a root-key passphrase and export path (or
root_key: discard), as below:
  private-ca  a CA for your own names, created at the server's first
              start. --name <dns-or-ip> (repeatable) lists what clients type;
              with none, localhost only and the loopback bind. A LAN name also
              sets server.http.host to 0.0.0.0. The root key is written once,
              encrypted, to --root-key-export-path (keep it offline), unless
              --root-key discard. The passphrase is never a flag: the server
              reads KEYORIX_CA_ROOT_KEY_PASSPHRASE (or its _FILE form, or
              --root-key-passphrase-file's file) at its first start.
  acme        a public domain (ADR-126 2.6): --name <domain> (repeatable) and
              --acme-email; the server obtains the certificate from Let's
              Encrypt, or from --acme-directory-url (an internal ACME CA such
              as step-ca), and listens on 0.0.0.0:443 for TLS-ALPN-01. Not
              towards a public CA in the air-gapped build.
  byo         your organisation's certificate: --byo-cert-file, --byo-key-file,
              --byo-ca-bundle-file and every --name; checked now.
  proxy       a TLS-terminating proxy in front: --trusted-proxy (repeatable);
              the server answers only those peers in cleartext.
  self-signed the self-signed certs/server.crt of earlier releases, with no
              server.certificates block; --tls-dns-name (repeatable) adds DNS
              names to it, and alone also chooses it. Nothing renews it, and
              each client trusts the file itself.
The names also seed server.http.allowed_origins and webauthn.rp_id/rp_origins
(a passkey is bound to the RP ID, so settle the name now).

--dev writes a relaxed config instead, labelled DEV-ONLY: no TLS, no rate
limit, unauthenticated /metrics. For a throwaway local demo only; the
posture check reports it.

--secure-files does only the generation step, for an EXISTING config that an
orchestrator supplies (the container entrypoint uses it when
KEYORIX_INIT_SECURE_FILES=true): it creates the TLS certificate/key and
metrics token files that config references if they are missing, keeps any
that exist, and changes nothing else. --tls-dns-name adds a DNS name to a
generated certificate (e.g. the compose service name "backend").

--storage-type postgres writes the new config with storage.type: postgres and
no SQLite path, so init never creates a SQLite file for a PostgreSQL
deployment. Set storage.database.dsn (or host/name/user plus
KEYORIX_DB_PASSWORD) in the config, then run init again to finish. It applies
only to a config init writes: with an existing config whose storage.type
differs, init refuses instead of changing it. On PostgreSQL init leaves the
database alone (no table is created, and init is recorded in the audit chain
only when the schema already exists): 'admin migrate' creates the schema.

Exit codes: 0 on success, 1 on any failure (see the printed error message).`,
	RunE: runAdminInit,
}

func init() {
	initCmd.Flags().BoolVar(&initAll, "all", true, "Initialize all components")
	initCmd.Flags().BoolVar(&initEncryptionOnly, "encryption", false, "Initialize encryption key directories only")
	initCmd.Flags().BoolVar(&initDatabaseOnly, "database", false, "Initialize the database only")
	initCmd.Flags().BoolVar(&initLoggingOnly, "logging", false, "Initialize logging only")
	initCmd.Flags().BoolVar(&initOverwrite, "overwrite-existing", false, "Overwrite an existing config file (dangerous)")
	initCmd.Flags().BoolVar(&initSecureFiles, "secure-files", false, "Only generate the TLS certificate/key and metrics token files an existing config references, if missing; never writes the config")
	initCmd.Flags().StringSliceVar(&initTLSDNSNames, "tls-dns-name", nil, "Extra DNS name for a generated TLS certificate (repeatable)")
	initCmd.Flags().StringVar(&initStorageType, "storage-type", "", "Storage backend for a newly written config: sqlite (default) or postgres (no SQLite file is created)")
	initCmd.Flags().BoolVar(&initDev, "dev", false, "Write the relaxed DEV-ONLY config (no TLS, no rate limit, unauthenticated /metrics) for a local demo; never for production")

	// How clients reach the server (ADR-126 section 2.2). A passphrase is never a flag.
	f := initCmd.Flags()
	f.StringVar(&initCerts.mode, "certificates", "", "How clients reach this server: private-ca (a CA for your names, trusted once by fingerprint; the default without a terminal, for localhost), acme (a public domain, certificate from Let's Encrypt or your ACME CA), byo (your organisation's certificate), proxy (a TLS-terminating proxy in front), or self-signed (the certs/server.crt of earlier releases). On a terminal init asks when this is not given")
	f.StringSliceVar(&initCerts.names, "name", nil, "A DNS name or IP address clients type (repeatable); with private-ca, byo and acme (DNS names only)")
	f.StringVar(&initCerts.rootKey, "root-key", "", "private-ca: export (default; the root key is written once, encrypted, to --root-key-export-path) or discard (destroyed)")
	f.StringVar(&initCerts.exportPath, "root-key-export-path", "", "private-ca: absolute path on removable media for the encrypted root key")
	f.StringVar(&initCerts.passFile, "root-key-passphrase-file", "", "private-ca: file (0600) holding the export passphrase (the server never asks for it on a terminal); or set KEYORIX_CA_ROOT_KEY_PASSPHRASE or KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE")
	f.StringSliceVar(&initCerts.proxies, "trusted-proxy", nil, "proxy: address or network of a proxy or load balancer allowed to connect (repeatable)")
	f.StringVar(&initCerts.byoCert, "byo-cert-file", "", "byo: certificate (chain) file")
	f.StringVar(&initCerts.byoKey, "byo-key-file", "", "byo: private key file")
	f.StringVar(&initCerts.byoCA, "byo-ca-bundle-file", "", "byo: CA bundle the certificate must chain to (empty = this machine's system CAs)")
	f.StringVar(&initCerts.acmeEmail, "acme-email", "", "acme: contact e-mail registered with the ACME CA")
	f.StringVar(&initCerts.acmeDirectory, "acme-directory-url", "", "acme: directory URL of an internal ACME CA (empty = Let's Encrypt)")
	addRecoveryKeyFlags(initCmd, &initRecoveryKeyFlags)
}

func runAdminInit(cmd *cobra.Command, args []string) error { // NOSONAR -- cognitive complexity 17, suppress go:S3776
	configPath := configPathFlag
	if configPath == "" {
		configPath = "./keyorix.yaml"
	}

	fmt.Println("Keyorix Server Admin: init")
	fmt.Println("==========================")

	if initSecureFiles {
		// The config an orchestrator supplies: --config, else
		// KEYORIX_CONFIG_PATH (what the server itself will load), not init's
		// own ./keyorix.yaml default.
		return runAdminInitSecureFiles(config.ResolvedPath(configPathFlag))
	}

	setupAll := initAll
	if initEncryptionOnly || initDatabaseOnly || initLoggingOnly {
		setupAll = false
	}

	if err := validateInitStorageType(initStorageType); err != nil {
		return err
	}
	// Before anything is written, like rotate: a refused flag leaves no file behind.
	recipient, err := checkRecoveryKeyFlags("init", initRecoveryKeyFlags, cmd.OutOrStdout(), cmd.ErrOrStderr())
	if err != nil {
		return err
	}

	// Decided before anything is written: a refused choice leaves no file behind.
	_, statErr := os.Stat(configPath)
	keepingConfig := statErr == nil && !initOverwrite
	interactive := stdinIsTerminal() && term.IsTerminal(int(os.Stdout.Fd())) // #nosec G115 -- a file descriptor fits an int
	choice, defaulted, err := resolveCertChoice(initCerts, initTLSDNSNames, initDev, keepingConfig, interactive, os.Stdin, os.Stdout)
	if err != nil {
		return err
	}

	if err := checkInitExportPath(choice, configPath); err != nil {
		return err
	}

	wroteConfig, err := generateAdminConfigFile(configPath, choice)
	if err != nil {
		return fmt.Errorf("failed to generate config file: %w", err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	if err := checkInitStorageType(cfg, initStorageType); err != nil {
		return err
	}
	// Only for the config this run wrote: an existing install is never changed.
	if wroteConfig && !initDev {
		if err := generateSecureBaselineFiles(cfg, initTLSDNSNames); err != nil {
			return fmt.Errorf("failed to generate TLS certificate / metrics token: %w", err)
		}
	}
	if wroteConfig && choice != nil {
		for _, line := range choice.notes() {
			fmt.Println(line)
		}
	}
	if wroteConfig && defaulted {
		fmt.Println(defaultChoiceNote)
	}
	if wroteConfig && choice == nil && !initDev {
		fmt.Println(selfSignedNote)
	}
	if cfg.Storage.Type == "" {
		cfg.Storage.Type = "local"
	}
	if wroteConfig && initStorageType == "postgres" && cfg.Storage.Database.DSN == "" && cfg.Storage.Database.Host == "" {
		// Nothing to connect to yet, and the lock below needs a connection.
		fmt.Printf("\nConfig written with storage.type: postgres and no SQLite file. Set storage.database.dsn (or host/name/user and KEYORIX_DB_PASSWORD) in %s, then run 'keyorix-server admin init' again to finish.\n", configPath)
		return nil
	}

	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	if setupAll || initEncryptionOnly {
		if err := initializeAdminEncryption(cfg); err != nil {
			return fmt.Errorf("failed to initialize encryption: %w", err)
		}
	}

	if setupAll || initDatabaseOnly {
		if err := initializeAdminDatabase(cfg); err != nil {
			return fmt.Errorf("failed to initialize database: %w", err)
		}
	}

	if setupAll || initLoggingOnly {
		if err := initializeAdminLogging(); err != nil {
			return fmt.Errorf("failed to initialize logging: %w", err)
		}
	}

	// Before the closing hints (#3523): on SQLite this audit write opens the
	// database and creates its -wal/-shm files, so the hints that tell an
	// operator which files to delete come after everything init created.
	if err := recordInitAction(cfg, configPath); err != nil {
		return err
	}

	// The recovery key, last (ADR-108 Amendment 1, T7): on SQLite the write
	// above created the schema. PostgreSQL is left alone until 'admin migrate',
	// which runs this step after it creates the schema.
	rk := recoveryKeyNotRun
	if (setupAll || initDatabaseOnly) && (cfg.Storage.Type == "local" || cfg.Storage.Type == "sqlite") {
		rk, err = installRecoveryKey(cfg, cmd.InOrStdin(), cmd.OutOrStdout(), initRecoveryKeyFlags, recipient)
		if err != nil {
			return fmt.Errorf("init completed, but no recovery key was stored: %w", err)
		}
	} else if initRecoveryKeyFlags.any() {
		fmt.Println("note: --recovery-key-file, --recipient and --output were not used: init creates the recovery key only in its " +
			"database step on SQLite. On PostgreSQL pass them to 'keyorix-server admin migrate', which creates the schema and then the key.")
	}

	fmt.Println("\nKeyorix system initialization completed successfully.")
	fmt.Printf("Config file: %s\n", configPath)
	if cfg.Storage.Type == "local" || cfg.Storage.Type == "sqlite" {
		fmt.Printf("Using PostgreSQL instead? Delete the SQLite files created here (%[1]s, %[1]s-wal, %[1]s-shm and %[1]s.*.lock) "+
			"and run 'keyorix-server admin init --storage-type postgres' in a fresh directory (or set storage.type: postgres and "+
			"storage.database.dsn in the config BEFORE the steps below).\n", filepath.Base(cfg.Storage.Database.Path))
	}
	printInitNextSteps(rk)

	return nil
}

// recordInitAction records `admin init` in the audit chain, strictly
// (auditAdminAction): a failed write makes init exit non-zero instead of
// printing a note. Re-running init is safe (it keeps every file that exists),
// so the re-run retries the record.
//
// It cannot be audit-first like the encryption commands: on the install init is
// for there is no audit chain yet. Its database step creates an empty SQLite
// file, and this write's own storage open creates the schema the event lands
// in.
//
// The one exception, unrecorded by design: PostgreSQL without the schema. Init
// leaves a PostgreSQL database alone until `admin migrate` (#3523), and writing
// the event would migrate it (TestAdminInit_PostgresWithoutSchema_UnrecordedByDesign,
// docs/operator/known-limitations.md). `admin migrate`, which creates the
// schema, records its own event strictly.
func recordInitAction(cfg *config.Config, configPath string) error {
	description := fmt.Sprintf("ran `keyorix-server admin init` (config=%s)", configPath)
	if isPostgresStorage(cfg) {
		migrated, err := databaseHasAuditSchema(cfg)
		if err != nil {
			return fmt.Errorf("init completed, but cannot tell whether the database has an audit chain to record it in: %w", err)
		}
		if !migrated {
			fmt.Println(description)
			fmt.Println(initUnrecordedNote)
			return nil
		}
	}
	if err := auditAdminAction(cfg, "admin.init", description); err != nil {
		return fmt.Errorf("init completed, but it is not recorded in the audit chain; re-run `keyorix-server admin init` to record it (it keeps every existing file): %w", err)
	}
	return nil
}

// initUnrecordedNote is what init prints for recordInitAction's PostgreSQL
// exception.
const initUnrecordedNote = "note: not recorded to the audit chain: the database has no schema yet, and init leaves it alone; " +
	"'keyorix-server admin migrate' creates it, and its own event is recorded"

// databaseHasAuditSchema reports whether the configured database already holds
// the audit_events table, without migrating anything.
func databaseHasAuditSchema(cfg *config.Config) (bool, error) {
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		return false, err
	}
	defer closeGormDB(db)
	return hasAuditSchema(db)
}

// printInitNextSteps lists what to run after `admin init`, in the order that works:
// the schema is created before the setup is validated, and the recovery key is
// generated before the server's first start (it warns at every start until one exists).
// rk is what init's recovery-key step did: a stored or existing key is no step.
func printInitNextSteps(rk recoveryKeyStep) {
	fmt.Println("Next, in this order (add --config <path> to each if you did not use the default keyorix.yaml):")
	fmt.Println("  1. 'keyorix-server admin encryption init'  generate encryption keys (required before the server can start)")
	fmt.Println("  2. 'keyorix-server admin migrate'  create the database schema")
	fmt.Println("  3. 'keyorix-server admin validate --posture'  check the setup")
	switch rk {
	case recoveryKeyStored, recoveryKeyExists:
	case recoveryKeyNoTerminal:
		fmt.Println("  4. " + recoveryKeyNextStep(ceremonyInContainer()) + " The server warns at every start until one exists, and 'admin recover-admin' cannot be used until then")
	default:
		fmt.Println("  4. 'keyorix-server admin recovery-key rotate'  create the admin recovery key unless 'admin migrate' created it on a terminal (shown once; the server warns at every start until one exists, and 'admin recover-admin' cannot be used until then)")
	}
	fmt.Println("Also available: 'keyorix-server admin audit' to check file permissions")
}

// runAdminInitSecureFiles is `admin init --secure-files`: generation only, for
// a config that already exists. Asked for explicitly (an orchestrator's
// entrypoint opts in), so it is not a silent change to an existing install.
func runAdminInitSecureFiles(configPath string) error {
	if initDev {
		return fmt.Errorf("--secure-files and --dev cannot be combined")
	}
	if first := initCerts.firstSet(); first != "" {
		return fmt.Errorf("%s applies to a config init writes, and --secure-files never writes one: edit server.certificates in the existing config", first)
	}
	if _, err := os.Stat(configPath); err != nil {
		return fmt.Errorf("--secure-files needs an existing config: %w", err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	if err := generateSecureBaselineFiles(cfg, initTLSDNSNames); err != nil {
		return fmt.Errorf("failed to generate TLS certificate / metrics token: %w", err)
	}
	return nil
}

// generateAdminConfigFile writes the config template (the DEV-ONLY variant
// with --dev) unless a config already exists, and reports whether it wrote one.
func generateAdminConfigFile(configPath string, choice *certChoice) (bool, error) {
	fmt.Printf("Generating config file: %s\n", configPath)

	if _, err := os.Stat(configPath); err == nil && !initOverwrite {
		fmt.Printf("Config file already exists: %s\n", configPath)
		fmt.Println("   Use --overwrite-existing to overwrite")
		return false, nil
	}

	tpl := configs.DefaultConfigTemplate
	if initDev {
		dev, err := configs.DevConfigTemplate()
		if err != nil {
			return false, err
		}
		tpl = dev
	}
	if initStorageType == "postgres" {
		pg, err := templateForPostgres(tpl)
		if err != nil {
			return false, err
		}
		tpl = pg
	}
	if choice != nil {
		rendered, err := renderCertConfig(tpl, choice)
		if err != nil {
			return false, err
		}
		tpl = rendered
	}

	if err := os.MkdirAll(filepath.Dir(configPath), 0750); err != nil {
		return false, fmt.Errorf("failed to create config directory: %w", err)
	}

	if err := securefiles.SecureWriteFileSync(".", configPath, tpl, 0600); err != nil {
		return false, fmt.Errorf("failed to write config file: %w", err)
	}

	if initDev {
		fmt.Printf("Config file created: %s (DEV-ONLY: no TLS, no rate limit, unauthenticated /metrics -- never use it for production)\n", configPath)
	} else {
		fmt.Printf("Config file created: %s (secure baseline)\n", configPath)
	}
	return true, nil
}

var (
	templateTypeLine = regexp.MustCompile(`(?m)^  type: sqlite\b.*$`)
	templatePathLine = regexp.MustCompile(`(?m)^    path: "keyorix\.db"\n`)
)

// templateForPostgres makes the storage choice in the config text itself, before
// anything is written or opened: storage.type: postgres and no SQLite path. It
// fails closed when the template no longer has the lines it edits.
func templateForPostgres(tpl []byte) ([]byte, error) {
	if !templateTypeLine.Match(tpl) || !templatePathLine.Match(tpl) {
		return nil, fmt.Errorf("config template has no storage.type / storage.database.path line to switch to postgres")
	}
	tpl = templateTypeLine.ReplaceAll(tpl, []byte("  type: postgres  # chosen with `admin init --storage-type postgres`: set storage.database.dsn (Option A) or host/name/user (Option B) below; the password comes from KEYORIX_DB_PASSWORD or KEYORIX_DB_PASSWORD_FILE"))
	return templatePathLine.ReplaceAll(tpl, nil), nil
}

func validateInitStorageType(typ string) error {
	switch typ {
	case "", "sqlite", "postgres":
		return nil
	}
	return fmt.Errorf("--storage-type must be sqlite or postgres, got %q", typ)
}

// checkInitStorageType refuses a --storage-type that disagrees with the config
// init is about to use (an existing config is never changed), before init
// creates any database file for the wrong backend.
func checkInitStorageType(cfg *config.Config, typ string) error {
	if typ == "" {
		return nil
	}
	isPG := cfg.Storage.Type == "postgres" || cfg.Storage.Type == "postgresql"
	if (typ == "postgres") != isPG {
		return fmt.Errorf("--storage-type %s does not match the existing config (storage.type: %q); init never changes an existing config: edit storage.type yourself or init in a fresh directory", typ, cfg.Storage.Type)
	}
	return nil
}

func initializeAdminDatabase(cfg *config.Config) error {
	// #2980: the SQLite file is only this deployment's database when the backend
	// is SQLite. For PostgreSQL (or remote) there is nothing to pre-create on
	// disk, and creating one leaves a stray, unused keyorix.db behind.
	switch cfg.Storage.Type {
	case "postgres", "postgresql":
		fmt.Printf("Database: storage.type is %q, no local database file to create (run 'keyorix-server admin migrate' to create the schema)\n", cfg.Storage.Type)
		// PG-VERIFYFULL-1: say how the connection will be protected, and fail
		// init on a TLS trust setting the server would refuse to boot on.
		line, err := config.DatabaseTLSPosture(&cfg.Storage.Database)
		if err != nil {
			return err
		}
		fmt.Println(line)
		return nil
	case "remote":
		fmt.Printf("Database: storage.type is %q, no local database file to create (run 'keyorix-server admin migrate' to create the schema)\n", cfg.Storage.Type)
		return nil
	}
	// Create the file the server opens: a DSN suffix or "file:" URI names it,
	// and creating the raw string left a stray file beside the real database.
	rawDBPath := cfg.Storage.Database.Path
	if file, isRealFile := sqlitepath.DatabaseFile(rawDBPath); isRealFile {
		rawDBPath = file
	} else if rawDBPath != "" {
		fmt.Printf("Database: SQLite (storage.type %q), storage.database.path %q is in-memory, no database file to create (run 'keyorix-server admin migrate' to create the schema)\n", cfg.Storage.Type, rawDBPath)
		return nil
	}
	dbPath := filepath.Clean(rawDBPath)
	if strings.Contains(dbPath, "..") {
		return fmt.Errorf("invalid path for database: %s", dbPath)
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0750); err != nil {
		return fmt.Errorf("failed to create database directory: %w", err)
	}
	// O_EXCL makes the create atomic: no TOCTOU window between stat and open.
	// If the file already exists, OpenFile returns an error we treat as "ok".
	file, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	state := "created"
	if err == nil {
		if cerr := file.Close(); cerr != nil {
			return fmt.Errorf("failed to close database file: %w", cerr)
		}
	} else if os.IsExist(err) {
		state = "already present"
	} else {
		return fmt.Errorf("failed to create database file: %w", err)
	}
	// Say which backend init set up, so an operator who meant PostgreSQL sees it
	// at once (#3523) instead of finding the file afterwards.
	fmt.Printf("Database: SQLite (storage.type %q), file %s %s (run 'keyorix-server admin migrate' to create the schema)\n", cfg.Storage.Type, dbPath, state)
	return nil
}

func initializeAdminEncryption(cfg *config.Config) error {
	// The KEK is passphrase-derived and never on disk (ADR-004); only the salt
	// and the wrapped DEK need directories.
	dekDir := filepath.Dir(cfg.Storage.Encryption.DEKPath)
	if err := os.MkdirAll(dekDir, 0750); err != nil {
		return fmt.Errorf("failed to create DEK directory: %w", err)
	}
	// #4395: no salt directory for a provider that never reads a salt.
	if saltPath := cfg.Storage.Encryption.EffectiveSaltPath(); saltPath != "" {
		if err := os.MkdirAll(filepath.Dir(saltPath), 0750); err != nil {
			return fmt.Errorf("failed to create salt directory: %w", err)
		}
	}
	return nil
}

func initializeAdminLogging() error {
	logPath := filepath.Clean("keyorix.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0750); err != nil {
		return fmt.Errorf("failed to create logging directory: %w", err)
	}
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		if cerr := file.Close(); cerr != nil {
			return fmt.Errorf("failed to close log file: %w", cerr)
		}
	} else if !os.IsExist(err) {
		return fmt.Errorf("failed to create log file: %w", err)
	}
	return nil
}
