// audit_verify.go implements `keyorix-server admin verify-audit` (ADR-108
// §B4, docs/design-b4-offline-audit-verify.md): offline verification of the
// ADR-029 audit tamper-evidence hash chain directly against a database
// artifact, without trusting or needing a running Keyorix server.
//
// This file is deliberately thin: it resolves flags to an
// internal/auditverify.DB and internal/auditverify.Options and calls
// auditverify.Verify — no chain-walk, hash, or checkpoint logic lives here
// (design's own task requirement; see internal/auditverify's own doc.go for
// why that independence matters).
package admin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/internal/serverguard"
	"github.com/spf13/cobra"
)

// anchorSourceFlag/Config/None are the values reported as
// Result.AnchorSource (design §10 Q5 addendum) — the exact strings the
// review on #2084 asked for.
const (
	anchorSourceFlag   = "flag"
	anchorSourceConfig = "config (audit.offline_anchor_path)"
	anchorSourceNone   = "none"
)

var (
	verifyAuditDBPath       string
	verifyAuditPGDSN        string
	verifyAuditKeyFile      string
	verifyAuditPrevKeyFiles []string
	verifyAuditAnchorFile   string
	verifyAuditTSARootFile  string
	verifyAuditJSON         bool
	verifyAuditDeploymentID string
)

var verifyAuditCmd = &cobra.Command{
	Use:   "verify-audit",
	Short: "Offline-verify the audit tamper-evidence hash chain against a database artifact",
	Long: `verify-audit re-walks the ADR-029 audit hash chain directly from a database
artifact -- a detached copy (--db/--pg-dsn) or, by default, this host's own
configured database -- WITHOUT trusting or needing a running Keyorix server
process to be honest, or even running. Read-only: never writes to the
database it verifies.

WHAT THIS PROVES: a bare re-walk detects any modification, deletion,
insertion, or reordering of a row still present in the table. With
--checkpoint-key-file (the KEK-derived checkpoint signing key, written by
'admin audit export-checkpoint-key' -- never the KEK or passphrase itself), it
additionally detects tail-truncation and genesis re-seed against the
certified high-water mark. With --anchor (or, if not passed, audit.
offline_anchor_path from config -- an offline anchor source: a checkpoint
export written to write-once media by 'admin audit export-checkpoint'), it cross-checks the live
chain against a signed checkpoint snapshot held OUTSIDE this host -- catching
a truncation or re-seed even if the local checkpoint/high-water rows were
themselves deleted. With --tsa-roots (a PEM bundle of trusted RFC 3161 TSA
root certs), it independently re-verifies a checkpoint's or --anchor's
timestamp token against a third-party time-stamping authority -- the one
check that needs NO shared secret at all (no --checkpoint-key-file, no trust
in this host), and the strongest guarantee this tool can offer.

WHAT THIS DOES NOT PROVE: a host admin who holds BOTH this database and its
checkpoint signing key can fabricate a fully self-consistent, validly-
checkpointed history -- this tool proves only that a DB-only actor (without
that key) could not have tampered undetectably with what a signed record in
the database (checkpoint, high-water mark, verification state) certified.
With the key but none of those (never written, or erased with the chain
recomputed from genesis), the verdict is INDETERMINATE, never VALID: only
--anchor-dir or --anchor can settle it. Without
--checkpoint-key-file, tail-truncation and genesis re-seed are not detected
at all -- a shorter, self-consistent chain still verifies, by design (ADR-029
documents this as the bare re-walk's known limit). A retention gap left by a
sanctioned purge that cannot be authenticated is reported INDETERMINATE,
never silently VALID (which would hide a real gap) and never BROKEN (which
would false-alarm on every purged deployment). Every run's report includes a
"what this does not prove" section stating these limits given the inputs it
was actually handed -- read it, not just the top-line verdict.

Lock: with --db or --pg-dsn, this command never touches the database a
running server might be attached to, so it takes no lock. Without either
flag, it verifies the CONFIGURED live database and acquires the same
exclusive lock every other admin command does (internal/serverguard) for its
entire run, refusing (unless --force) if a server or another admin command
already holds it.

If --anchor is not passed and a config file EXISTS but fails to load (bad
YAML, a permissions problem), this is a hard error (exit 3), not a silent
"no anchor" -- an operator who configured audit.offline_anchor_path must
never have that setting silently dropped because their config also happened
to break. Every report (human and --json) states which source actually
served the anchor: "flag", "config (audit.offline_anchor_path)", "anchor-dir"
or "none".

--anchor-dir (repeatable: the server's replicas share one directory; pass
several for copies taken off other hosts) reads every *.json
'export-checkpoint' file in a directory kept outside the database: the one
audit.anchor_publication.dir names, or where your export-checkpoint runs
write. The newest anchor that authenticates under --checkpoint-key-file (or a
--previous-checkpoint-key-file) and a seal list the trail holds is checked
like --anchor, so a whole trail rolled back below it (a restore while no
server ran) reads BROKEN. An anchor under the current key version that
authenticates under none of the trail's seal lists reads BROKEN too (the
trail was rolled back past an accepted loss, or the file was altered). Files
under another key version, or that are not anchors, are listed and never
trusted; when no file authenticates (or the directories are
empty) the verdict is at best INDETERMINATE. A directory that is missing or
cannot be read is exit 3, never read as empty. It cannot be combined with
--anchor or audit.offline_anchor_path.

A chain with an accepted audit loss ('admin audit accept-loss') is reported
SEALED: the rows that remain verify, the chain is not whole. The seal records
are authenticated with --checkpoint-key-file; without it a sealed chain reads
BROKEN (the seal cannot be trusted, so the gap is not stepped over). Each seal
is listed with the rows it recorded as unpinned (nothing signed pinned them when
the loss was accepted) and the anchor it names: the SHA-256 of an --anchor file
is compared with that digest, which is how a seal accepted with --anchor-sha256
gets checked at all. Neither changes the verdict.

A chain whose audit rows were modified after they were written and restored to
their certified originals (a repair record; the command that writes one is
not shipped yet) is reported REPAIRED:
every row verifies, the chain was tampered with. Each repair is listed with the
rows it restored, who approved it and the SHA-256 of the modified bytes it keeps.
A chain with both an accepted loss and a repair reads SEALED and lists both.

Exit codes: 0 VALID, 1 BROKEN (tamper detected), 2 INDETERMINATE (could not
fully verify -- e.g. an unauthenticated retention gap, no key to check a
real truncation, or a key but nothing signed in the database to check the
rows against), 3 usage/input error (bad DSN, unreadable file, malformed
key or anchor, or an unloadable config file that could have configured one),
4 SEALED (verified since an accepted audit loss; never VALID again),
5 REPAIRED (every row verifies; modified rows were restored to their certified
originals; never VALID again).
Never 0 when something was silently left unverified.`,
	RunE: runVerifyAudit,
}

func init() {
	verifyAuditCmd.Flags().StringVar(&verifyAuditDBPath, "db", "",
		"Verify this SQLite file directly (opened read-only), instead of the configured database. A WAL-mode file is verified from a temporary copy of the whole database under $TMPDIR, removed when the command ends (also on Ctrl-C/SIGTERM): point TMPDIR at the evidence volume")
	verifyAuditCmd.Flags().StringVar(&verifyAuditPGDSN, "pg-dsn", "",
		"Verify this Postgres DSN directly, instead of the configured database. Point it at a detached copy, never at a database a running server uses: this mode takes no lock, and a purge running during the walk can make a valid chain read BROKEN")
	verifyAuditCmd.Flags().StringVar(&verifyAuditKeyFile, "checkpoint-key-file", "",
		"Path to the derived audit-checkpoint signing key (hex or base64) -- enables checkpoint/high-water/truncation checks")
	verifyAuditCmd.Flags().StringArrayVar(&verifyAuditPrevKeyFiles, "previous-checkpoint-key-file", nil,
		"Path to a checkpoint signing key of an earlier key epoch (before a rotate-kek / migrate-provider); repeatable -- checks the old-key signature of each key transition record")
	verifyAuditCmd.Flags().StringVar(&verifyAuditAnchorFile, "anchor", "",
		"Path to a JSON checkpoint snapshot held externally (e.g. an 'export-checkpoint' export) -- cross-checks the live chain against a copy this host does not control. Defaults to audit.offline_anchor_path from config when not passed")
	verifyAuditCmd.Flags().StringVar(&verifyAuditTSARootFile, "tsa-roots", "",
		"Path to a PEM bundle of trusted RFC 3161 TSA root certs -- independently re-verifies a checkpoint's or --anchor's timestamp token against them, without needing --checkpoint-key-file or any other shared secret")
	verifyAuditCmd.Flags().StringVar(&verifyAuditDeploymentID, "deployment-id", "",
		"The deployment id the audit trail must be bound to (recorded off this host when the deployment was bound) -- pins it instead of trusting the audit_deployment_id row of the database under test; a trail, checkpoint or anchor of another deployment reads BROKEN")
	verifyAuditCmd.Flags().BoolVar(&verifyAuditJSON, "json", false,
		"Emit the verification result as JSON instead of a human report")
	rootCmd.AddCommand(verifyAuditCmd)
}

// exitCodeError carries a specific process exit code, read by Execute (see
// admin.go) instead of its default "any error is exit 1" mapping.
// verify-audit's exit code is part of its documented contract (0/1/2/3,
// design §6) — a verdict, not merely success/failure — so it cannot use
// Execute's default.
type exitCodeError struct {
	code int
	err  error
}

func (e *exitCodeError) Error() string { return e.err.Error() }
func (e *exitCodeError) Unwrap() error { return e.err }

func newExitCodeError(code int, err error) error {
	return &exitCodeError{code: code, err: err}
}

func runVerifyAudit(cmd *cobra.Command, args []string) error {
	// Loaded once: cs distinguishes "no config file at all" (design §10 Q2's
	// deliberately-supported --db/--pg-dsn-without-config case) from "a config
	// file exists but failed to load" (a real misconfiguration -- see
	// resolveOfflineAnchor, which is the only place this distinction matters).
	cs := loadConfigForVerifyAudit()

	opts, anchorSource, err := buildVerifyAuditOptions(cs)
	if err != nil {
		return newExitCodeError(3, err)
	}
	// stderr, so --json output on stdout stays parseable.
	for _, w := range auditverify.CheckpointKeyLenWarnings(opts) {
		fmt.Fprintln(os.Stderr, w)
	}

	db, lock, err := openVerifyAuditTarget(cs.cfg, cs.err)
	if err != nil {
		return newExitCodeError(3, err)
	}
	if dir := db.PrivateCopyDir(); dir != "" {
		fmt.Fprintf(os.Stderr, "verify-audit: verifying a temporary copy of %s in %s (removed when the command ends)\n", verifyAuditDBPath, dir)
	}
	stopSignalCleanup := removeCopyOnSignal(db)
	defer func() {
		stopSignalCleanup()
		_ = db.Close()
		if lock != nil {
			_ = lock.Release()
		}
	}()
	verifyAuditBeforeVerifyHook()
	opts.WitnessPath = verifyAuditWitnessPath(cs.cfg)

	result, err := auditverify.Verify(context.Background(), db, opts)
	if err != nil {
		return newExitCodeError(3, fmt.Errorf("verification failed to run: %w", err))
	}
	result.AnchorSource = anchorSource

	printVerifyAuditReport(result)

	if result.Verdict != auditverify.VerdictValid {
		return newExitCodeError(result.ExitCode(), fmt.Errorf("audit chain verification: %s", result.Verdict))
	}
	return nil
}

// verifyAuditBeforeVerifyHook runs between opening the database and walking
// it; tests replace it to hold a run at that point (the signal-cleanup test).
var verifyAuditBeforeVerifyHook = func() {}

// removeCopyOnSignal makes SIGINT and SIGTERM delete the private copy of the
// whole database that `--db` verifies a WAL-mode file from
// (auditverify.OpenSQLiteReadOnly, under $TMPDIR) before the process exits
// with 128+signal: admin.Execute installs no signal handling, so an
// interrupted run used to leave that copy behind. The copy is removed without
// closing the handle, since Close waits for a running query. The exclusive
// lock of the config fallback needs no release here: the kernel (flock) or
// the closed connection (Postgres advisory lock) drops it at exit. SIGKILL
// cannot be caught; the runbook says what to delete then. The returned func
// stops watching.
func removeCopyOnSignal(db *auditverify.DB) (stop func()) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case sig := <-sigCh:
			db.RemovePrivateCopy()
			fmt.Fprintf(os.Stderr, "verify-audit: interrupted by %s before a verdict; any temporary copy of the database was removed\n", sig)
			code := 130
			if s, ok := sig.(syscall.Signal); ok {
				code = 128 + int(s)
			}
			os.Exit(code)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(sigCh)
		close(done)
	}
}

// configLoadState is loadConfig's raw (cfg, err) result PLUS whether the
// config file exists at all. openVerifyAuditTarget only ever needs the raw
// pair (it already tolerates a missing file when --db/--pg-dsn is given, and
// requires cfg regardless of why loading failed otherwise); resolveOfflineAnchor
// is the one place that needs to tell "nothing to load" apart from "loading
// failed" (see its own doc comment).
type configLoadState struct {
	cfg         *config.Config
	err         error
	fileMissing bool
}

// loadConfigForVerifyAudit wraps loadConfig with an independent check of
// whether the resolved config path exists, resolved the same way
// config.Load itself resolves it (mirrors server/admin/audit.go's own
// runAdminAudit, which needs the identical resolved path for its own
// purposes).
func loadConfigForVerifyAudit() configLoadState {
	configPath := filepath.Clean(config.ResolvedPath(configPathFlag))
	_, statErr := os.Stat(configPath)
	cfg, err := loadConfig()
	return configLoadState{cfg: cfg, err: err, fileMissing: os.IsNotExist(statErr)}
}

// buildVerifyAuditOptions resolves --checkpoint-key-file/--anchor/--tsa-roots
// into an auditverify.Options, plus the anchor source string for the report
// (design §10 Q5 addendum). All interpretation of the anchor bundle's JSON
// lives in auditverify.ParseExternalAnchorBundle, not here.
func buildVerifyAuditOptions(cs configLoadState) (auditverify.Options, string, error) {
	var opts auditverify.Options
	if verifyAuditDeploymentID != "" {
		if !auditverify.ValidDeploymentID(verifyAuditDeploymentID) {
			return opts, "", fmt.Errorf("--deployment-id: want 1 to 64 characters of [A-Za-z0-9._-]")
		}
		opts.DeploymentID = verifyAuditDeploymentID
	}
	if verifyAuditKeyFile != "" {
		key, err := readCheckpointKeyFile(verifyAuditKeyFile)
		if err != nil {
			return opts, "", fmt.Errorf("--checkpoint-key-file: %w", err)
		}
		opts.CheckpointKey = key
	}
	for _, path := range verifyAuditPrevKeyFiles {
		key, err := readCheckpointKeyFile(path)
		if err != nil {
			return opts, "", fmt.Errorf("--previous-checkpoint-key-file: %w", err)
		}
		opts.PreviousCheckpointKeys = append(opts.PreviousCheckpointKeys, key)
	}

	anchorPath, anchorSource, err := resolveOfflineAnchor(cs)
	if err != nil {
		return opts, "", err
	}
	if anchorPath != "" {
		data, err := secretenv.ReadRegularFile("audit anchor", anchorPath) // operator-supplied path (flag or config); a FIFO is refused, not waited on
		if err != nil {
			return opts, anchorSource, fmt.Errorf("--anchor: read %q: %w", anchorPath, err)
		}
		bundle, err := auditverify.ParseExternalAnchorBundle(data)
		if err != nil {
			return opts, anchorSource, fmt.Errorf("--anchor: %w", err)
		}
		opts.ExternalAnchor = bundle
		sum := sha256.Sum256(data) // as accept-loss digests --anchor, so it compares with a seal's anchor digest
		opts.ExternalAnchorSHA256 = hex.EncodeToString(sum[:])
	}
	if anchorSource, err = applyVerifyAuditAnchorDirs(&opts, anchorSource); err != nil {
		return opts, anchorSource, err
	}
	if verifyAuditTSARootFile != "" {
		roots, err := readTSARootsFile(verifyAuditTSARootFile)
		if err != nil {
			return opts, anchorSource, fmt.Errorf("--tsa-roots: %w", err)
		}
		opts.TSARoots = roots
	}
	return opts, anchorSource, nil
}

// resolveOfflineAnchor resolves design §10 Q5's --anchor precedence AND
// classifies which source served it, for Result.AnchorSource: "flag",
// "config (audit.offline_anchor_path)", or "none".
//
// A config file that EXISTS but fails to load/parse is deliberately NOT
// treated the same as no config file at all. Before this function existed,
// buildVerifyAuditOptions took a bare *config.Config that was already nil in
// both cases -- so an operator who genuinely configured
// audit.offline_anchor_path, but whose config had since developed a typo or
// permissions problem, got a SILENT downgrade to a bare re-walk with no
// anchor and no indication why (found in review of #2084). When --anchor was
// not passed explicitly and cs reports a present-but-unloadable config file,
// this returns a hard error instead. An explicit --anchor always resolves
// regardless of cs, since it does not depend on config at all.
func resolveOfflineAnchor(cs configLoadState) (path, source string, err error) {
	if verifyAuditAnchorFile != "" {
		return verifyAuditAnchorFile, anchorSourceFlag, nil
	}
	if cs.cfg != nil && cs.cfg.Audit.OfflineAnchorPath != "" {
		return cs.cfg.Audit.OfflineAnchorPath, anchorSourceConfig, nil
	}
	if cs.err != nil && !cs.fileMissing {
		return "", "", fmt.Errorf(
			"--anchor was not passed, and audit.offline_anchor_path could not be checked because the config file "+
				"failed to load -- refusing to silently verify without a possibly-configured anchor: %w", cs.err)
	}
	return "", anchorSourceNone, nil
}

// readCheckpointKeyFile reads the derived audit-checkpoint signing key
// (design Q1: the derived key itself, never the KEK or passphrase), accepted
// as hex or base64 per the design's own documented flag contract.
func readCheckpointKeyFile(path string) ([]byte, error) {
	raw, err := readKeyFile(path) // secret: non-blocking open, FIFO refused (secretenv.OpenRegular)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("%q is empty", path)
	}
	if key, err := hex.DecodeString(trimmed); err == nil && len(key) > 0 {
		return key, nil
	}
	if key, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(key) > 0 {
		return key, nil
	}
	return nil, fmt.Errorf("%q is neither valid hex nor valid base64 (the derived checkpoint key must be one of those two encodings)", path)
}

// readTSARootsFile parses the PEM bundle of trusted RFC 3161 TSA root certs
// design §3's `--tsa-roots` flag takes -- the one check this design calls
// out as needing no shared secret at all (a public-key proof-of-existence),
// so it is deliberately independent of --checkpoint-key-file.
func readTSARootsFile(path string) (*x509.CertPool, error) {
	raw, err := secretenv.ReadRegularFile("TSA roots file", path) // operator-supplied path; a FIFO is refused, not waited on
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%q contains no valid PEM certificates", path)
	}
	return pool, nil
}

// openVerifyAuditTarget resolves --db/--pg-dsn/config precedence into an
// auditverify.DB. The returned lock is non-nil ONLY when this run fell back
// to the config's own live database (design Q2) — an explicit --db/--pg-dsn
// copy never touches that path, so it is never guarded. cfg/cfgErr are the
// single loadConfig() call runVerifyAudit already made: --db/--pg-dsn mode
// never needs cfg to have loaded (design §10 Q2), so cfgErr is surfaced only
// in the fallback branch below, where a live config-referenced database is
// genuinely required.
func openVerifyAuditTarget(cfg *config.Config, cfgErr error) (*auditverify.DB, *serverguard.Exclusive, error) {
	if verifyAuditDBPath != "" {
		db, err := auditverify.OpenSQLiteReadOnly(verifyAuditDBPath)
		if err != nil {
			return nil, nil, fmt.Errorf("open --db %q: %w", verifyAuditDBPath, err)
		}
		return db, nil, nil
	}
	if verifyAuditPGDSN != "" {
		db, err := auditverify.OpenPostgres(verifyAuditPGDSN)
		if err != nil {
			return nil, nil, fmt.Errorf("open --pg-dsn: %w", err)
		}
		return db, nil, nil
	}

	if cfgErr != nil {
		return nil, nil, cfgErr
	}
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return nil, nil, err
	}

	switch cfg.Storage.Type {
	case "postgres", "postgresql":
		cc, ccErr := config.ResolvePostgresConnConfig(&cfg.Storage.Database)
		if ccErr != nil {
			_ = lock.Release()
			return nil, nil, ccErr
		}
		db, err := auditverify.OpenPostgresConfig(cc)
		if err != nil {
			_ = lock.Release()
			return nil, nil, fmt.Errorf("open configured postgres database: %w", err)
		}
		return db, lock, nil
	case "remote":
		_ = lock.Release()
		return nil, nil, fmt.Errorf("storage.type is \"remote\" -- this host has no local database to verify; " +
			"run verify-audit against the hub's own database, or point --db/--pg-dsn at a copy of it")
	default: // "local", "sqlite", ""
		dbPath, err := configuredSQLiteDatabaseFile(cfg)
		if err != nil {
			_ = lock.Release()
			return nil, nil, err
		}
		// In place, under the exclusive lock: the server's own database is
		// not copied to $TMPDIR (only a --db artifact is).
		db, err := auditverify.OpenSQLiteReadOnlyInPlace(dbPath)
		if err != nil {
			_ = lock.Release()
			return nil, nil, fmt.Errorf("open configured database %q: %w", dbPath, err)
		}
		return db, lock, nil
	}
}

// verifyAuditWitnessPath is the host's high-water witness file of the
// database this run verifies, or "" when there is none to compare: only the
// configured SQLite database has one (wire_audit.go). A --db copy is not the
// deployment's database, so the deployment's witness proves nothing about it;
// Postgres keeps no witness.
func verifyAuditWitnessPath(cfg *config.Config) string {
	if verifyAuditDBPath != "" || verifyAuditPGDSN != "" || cfg == nil {
		return ""
	}
	switch cfg.Storage.Type {
	case "local", "sqlite": // as wire_audit.go sets the server's witness path
		dbPath := cfg.Storage.Database.Path
		if dbPath == "" {
			dbPath = "./secrets.db"
		}
		return auditverify.WitnessPath(dbPath)
	}
	return ""
}

// printVerifyAuditReport prints the human report (design §6) or, with
// --json, the raw Result as JSON. Both forms carry the "what this does not
// prove" section — a compliance tool that only states its limits in --help
// and drops them from the actual report output overstates what it proves.
func printVerifyAuditReport(r *auditverify.Result) {
	if verifyAuditJSON {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "failed to marshal result:", err)
			return
		}
		fmt.Println(string(b))
		return
	}

	fmt.Println("Offline audit-chain verification")
	fmt.Println("=================================")
	fmt.Printf("Verdict: %s\n", r.Verdict)
	if r.Reason != "" {
		fmt.Printf("  reason:           %s\n", r.Reason)
	}
	if r.FirstBrokenID != nil {
		fmt.Printf("  first broken id:  %d\n", *r.FirstBrokenID)
	}
	fmt.Printf("  range:            id %d..%d\n", r.Range.FromID, r.Range.ToID)
	fmt.Printf("  chained events:   %d\n", r.ChainedEvents)
	fmt.Printf("  unchained legacy: %d\n", r.UnchainedLegacyEvents)

	fmt.Println("\nCheckpoint:")
	switch {
	case !r.Checkpoint.Present:
		// Not "never written": a DB-write actor can delete every checkpoint row.
		fmt.Println("  none found in this database -- never written, or deleted (see what this run does not prove)")
	case r.Checkpoint.Authenticated:
		fmt.Printf("  authenticated, key version %q, certifies %d chained events\n",
			r.Checkpoint.KeyVersion, r.Checkpoint.ChainedEventsCertified)
	default:
		fmt.Println("  present but UNAUTHENTICATED -- no --checkpoint-key-file was supplied, or it did not verify")
	}

	if kt := r.KeyTransition; kt.Present {
		fmt.Printf("\nKey transitions: %d recorded, current epoch authenticated: %v, old-key signatures checked: %d\n",
			kt.Records, kt.Authenticated, kt.OldKeyVerified)
	}

	if st := r.Seal; st.Present {
		heading := "Accepted audit losses (seals)"
		if slices.ContainsFunc(st.Seals, func(sl auditverify.SealSummary) bool { return sl.Kind == auditverify.SealKindRepair }) {
			heading = "Seal records (accepted audit losses and repaired rows)"
		}
		fmt.Printf("\n%s: %d recorded, authenticated: %v\n", heading, st.Records, st.Authenticated)
		for _, sl := range st.Seals {
			if sl.Kind == auditverify.SealKindRepair {
				printRepairSeal(sl)
				continue
			}
			lost := "unmeasured"
			if sl.LostEvents >= 0 {
				lost = fmt.Sprintf("%d event(s)", sl.LostEvents)
			}
			fmt.Printf("  seal #%d at %s by %s: %s lost; reason: %s; evidence sha256 %s\n",
				sl.Seq, sl.At.UTC().Format(time.RFC3339), sl.Operator, lost, sl.Reason, sl.Evidence)
			for _, g := range sl.Gaps {
				fmt.Printf("    gap after #%d, resuming at #%d\n", g.LastGoodID, g.ResumeID)
			}
			if sl.Truncated {
				fmt.Println("    tail truncation")
			}
			for _, u := range sl.Unpinned {
				fmt.Printf("    unpinned: audit events #%d through #%d were pinned by no signed checkpoint, mark, anchor or state when the loss was accepted; a rewrite of them before the acceptance cannot be excluded\n", u.FromID, u.ThroughID)
			}
			if a := sl.Anchor; a != nil {
				how := "recorded by digest only"
				if a.VerifiedAtAcceptance {
					how = "verified at acceptance"
				}
				fmt.Printf("    anchor sha256 %s (%s): %s\n", a.Digest, how, a.Detail)
			}
		}
	}

	fmt.Println("\nRetention gap:")
	switch {
	case !r.RetentionGap.Present:
		fmt.Println("  none -- the chain reaches genesis")
	case r.RetentionGap.Sanctioned:
		fmt.Printf("  present before event #%d, SANCTIONED by an authenticated retention anchor\n", r.RetentionGap.RowID)
	default:
		fmt.Printf("  present before event #%d, UNAUTHENTICATED\n", r.RetentionGap.RowID)
	}

	if r.Anchor.Present {
		fmt.Println("\nCheckpoint external anchor (RFC 3161):")
		if r.Anchor.Verified {
			fmt.Printf("  verified against the configured trust root, provider %q, anchored at %s\n",
				r.Anchor.Provider, r.Anchor.AnchoredAt.Format(time.RFC3339))
		} else {
			fmt.Println("  present but not independently re-verified against a TSA trust root")
		}
	}

	fmt.Printf("\nAnchor source: %s\n", r.AnchorSource)
	for _, n := range r.AnchorDirNotes {
		fmt.Printf("  %s\n", n)
	}

	if r.ExternalAnchor.Supplied {
		flag := "--anchor"
		if r.AnchorSource == anchorSourceDir {
			flag = "--anchor-dir, newest authenticated anchor"
		}
		fmt.Printf("\nExternal anchor bundle (%s):\n", flag)
		if r.ExternalAnchor.SHA256 != "" {
			fmt.Printf("  sha256 %s\n", r.ExternalAnchor.SHA256)
		}
		if r.ExternalAnchor.Authenticated {
			fmt.Println("  authenticated and cross-checked against the live chain")
		} else {
			fmt.Println("  present but UNAUTHENTICATED -- its claims were not cross-checked against this database")
		}
	}

	fmt.Println("\nDeployment binding:")
	if d := r.Deployment; d.Bound {
		fmt.Printf("  bound to deployment %s (%s)\n", d.Fingerprint, d.Expected)
	} else {
		fmt.Println("  not bound to a deployment")
	}

	fmt.Println("\nOwed break-glass audit records:")
	switch {
	case !r.OwedBreakGlass.Checked:
		fmt.Printf("  NOT CHECKED -- %s\n", r.OwedBreakGlass.Error)
	case r.OwedBreakGlass.Unsettled == 0:
		fmt.Println("  none -- every break-glass activation's audit rows are in the chain")
	default:
		fmt.Printf("  %d UNSETTLED -- activation ids %v were granted while the audit log refused their rows;\n", r.OwedBreakGlass.Unsettled, r.OwedBreakGlass.ActivationIDs)
		fmt.Println("  the server writes them once the audit log accepts writes (docs/operator/break-glass-runbook.md)")
	}

	fmt.Println("\nWhat this run does NOT prove:")
	for _, np := range r.NotProven {
		fmt.Printf("  - %s\n", np)
	}

	fmt.Printf("\nGenerated at %s by %s.\n", r.GeneratedAt.Format(time.RFC3339), r.VerifierVersion)
}

// printRepairSeal prints one repair record of the verify-audit report.
func printRepairSeal(sl auditverify.SealSummary) {
	at := sl.At.UTC().Format(time.RFC3339)
	fmt.Printf("  repair seal #%d at %s by %s, approved by %s; reason: %s; evidence sha256 %s\n",
		sl.Seq, at, sl.Operator, sl.Approver, sl.Reason, sl.Evidence)
	for _, row := range sl.Rows {
		fmt.Printf("    audit event #%d was MODIFIED after it was written and restored from %s on %s by %s, approved by %s; "+
			"modified bytes kept in the record (sha256 %s); certified hash %s (%s)\n",
			row.ID, row.OriginalSourceDigest, at, sl.Operator, sl.Approver, row.ModifiedDigest, row.CertifiedHash, row.PinSource)
	}
}
