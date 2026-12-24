// audit_restart_chain.go implements `keyorix-server admin audit restart-chain`
// (ADR-134 §4.2-4.3, AUDIT-RESTART-CMD-1, #4824): the offline way to end a
// tamper alarm on a chain whose modified rows have no original, by closing the
// current segment with a signed commitment to it and opening a new one. The
// chain then reads RESTARTED (exit 7), never valid.
//
// This release plans only. It verifies, refuses every chain §4.3 refuses, and
// prints the plan and its digest; --confirm refuses with nothing written. A
// restart record is a version 3 seal record, and the server's own walk, which
// writes the checkpoint, the high-water mark and the verification state after
// it (§4.4 steps 2-4), does not read one yet (ADR-134 FORMAT-2). Writing the
// record before the server can certify past it would leave a chain it cannot
// finish. The planner and the one-transaction writer
// (auditverify.PlanRestart, store.AppendAuditSegmentRestart) are in place.
//
// Offline only, as repair-row: the exclusive database lock (--force refused),
// the master passphrase (the checkpoint key), the local recovery key from stdin
// and two different typed names. There is no online route: no HTTP or gRPC
// handler reaches it (TestRestartChain_NoOnlineRoute).
package admin

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/spf13/cobra"
)

var (
	restartChainExpectFirst uint64
	restartChainOperator    string
	restartChainApprover    string
	restartChainReason      string
	restartChainEvidence    string
	restartChainRecoveryKey string
	restartChainNoAnchorAck bool
	restartChainConfirm     bool
	restartChainPlanDigest  string
	restartChainPassphrase  crypto.PassphraseSource
)

var restartChainCmd = &cobra.Command{
	Use:   "restart-chain",
	Short: "Plan a segment restart of a broken audit chain whose modified rows have no original (plan only in this release)",
	Long: `Plans closing the current segment of a broken audit chain with a signed
commitment to it, byte for byte, and opening a new segment, so that the rows
written from then on are certified again. Use it only when the modified rows have
no original copy (with one, use 'admin audit repair-row'; for lost rows, 'admin
audit accept-loss'). After a restart the chain reads restarted, never valid.

This release plans only: it verifies, prints the plan and its digest, and writes
nothing. --confirm refuses until the server can certify a chain past a restart
record (ADR-134 FORMAT-2).

Run it with the server stopped: it takes the exclusive database lock (--force is
refused), the master passphrase and the local recovery key (--recovery-key -, read
from stdin; pass the passphrase with --passphrase-fd or --passphrase-file then).
--operator and --approver must be two different names. They are typed, not
authenticated: they do not prove that two people took part.

It verifies first and refuses, writing nothing: a chain that is not broken
(valid, sealed, repaired, restarted: nothing to restart; indeterminate: run a full
verification first), the legacy hash encoding, an untrusted seal record, a
first broken row other than --expect-first-broken-id, rows below the signed
retention anchor, a break that is not at a row, a break in a closed segment, only
lost rows, and a row written by a newer binary.

--expect-first-broken-id is the id the break report names. Without the SQLite
witness nothing here detects a database rolled back to before the restart: then
--no-anchor-dir-acknowledged is required and the record says rollback_check none.

Exit codes: 1 refused or plan printed (nothing written).`,
	RunE: runRestartChain,
}

func init() {
	f := restartChainCmd.Flags()
	f.Uint64Var(&restartChainExpectFirst, "expect-first-broken-id", 0, "The first broken id the break report names (required)")
	f.StringVar(&restartChainOperator, "operator", "", "Name of the person running the restart (stored in the audit chain; required)")
	f.StringVar(&restartChainApprover, "approver", "", "Name of the person approving the restart (stored; required, not the operator; typed, not authenticated)")
	f.StringVar(&restartChainReason, "reason", "", "Why, with the incident or ticket reference (stored in the audit chain, no secrets; required)")
	f.StringVar(&restartChainEvidence, "evidence-sha256", "", "SHA-256 (hex) of the evidence kept: the database copy and the verify-audit --json report (required)")
	f.StringVar(&restartChainRecoveryKey, "recovery-key", "", `Must be "-": the recovery key is read from stdin (required)`)
	f.BoolVar(&restartChainNoAnchorAck, "no-anchor-dir-acknowledged", false, "Plan without a rollback check (no SQLite witness): the record stores rollback_check none")
	f.BoolVar(&restartChainConfirm, "confirm", false, "Write the restart (refused in this release: nothing is written)")
	f.StringVar(&restartChainPlanDigest, "plan", "", "The plan digest the plan run printed (required with --confirm)")
	registerPassphraseFlags(restartChainCmd, &restartChainPassphrase)
	auditCmd.AddCommand(restartChainCmd)
}

// restartChainFlags validates the flags (before any passphrase or key read).
func restartChainFlags() (auditverify.RestartIdentity, error) {
	id := auditverify.RestartIdentity{Operator: strings.TrimSpace(restartChainOperator), Approver: strings.TrimSpace(restartChainApprover),
		OSUser: hostOperator(), Reason: strings.TrimSpace(restartChainReason), Evidence: strings.ToLower(restartChainEvidence)}
	id.Host, _ = os.Hostname()
	switch {
	case restartChainExpectFirst == 0:
		return id, fmt.Errorf("--expect-first-broken-id is required: the first broken id the break report names")
	case id.Operator == "":
		return id, fmt.Errorf("--operator is required")
	case id.Approver == "":
		return id, fmt.Errorf("--approver is required: the name of the person approving the restart (typed, not authenticated)")
	case strings.EqualFold(id.Operator, id.Approver):
		return id, fmt.Errorf("--operator and --approver must be two different names (typed, not authenticated: they do not prove that two people took part)")
	case id.Reason == "":
		return id, fmt.Errorf("--reason is required (an incident or ticket reference; it is stored, so no secrets)")
	case core.AuditLossTextProblem(id.Operator, id.Reason) != "":
		return id, fmt.Errorf("%s", core.AuditLossTextProblem(id.Operator, id.Reason))
	case core.AuditLossTextProblem(id.Approver, "") != "":
		return id, fmt.Errorf("%s", strings.Replace(core.AuditLossTextProblem(id.Approver, ""), "--operator", "--approver", 1))
	case !sha256HexRE.MatchString(restartChainEvidence):
		return id, fmt.Errorf("--evidence-sha256 must be the 64-hex-digit SHA-256 of the evidence you keep (for example: shasum -a 256 secrets.db.bak)")
	case restartChainRecoveryKey != "-":
		return id, fmt.Errorf(`--recovery-key must be exactly "-": the recovery key is read from stdin, never passed as a value`)
	case restartChainPassphrase.Stdin || (restartChainPassphrase.FDSet && restartChainPassphrase.FD == 0):
		return id, fmt.Errorf("the recovery key is read from stdin, so the master passphrase cannot be: pass it with --passphrase-fd (not 0) or --passphrase-file")
	case restartChainConfirm && !sha256HexRE.MatchString(restartChainPlanDigest):
		return id, fmt.Errorf("--confirm requires --plan <digest>: the 64-hex-digit plan digest the plan run printed")
	}
	return id, nil
}

func runRestartChain(cmd *cobra.Command, args []string) error {
	id, err := restartChainFlags()
	if err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if !cfg.Storage.Encryption.Enabled {
		return fmt.Errorf("storage.encryption is not enabled, so no checkpoint key exists to sign the restart with")
	}
	if cfg.Storage.Type == "remote" {
		return fmt.Errorf("storage.type is \"remote\": restart-chain runs on the host of the database it restarts")
	}
	fmt.Fprintln(os.Stderr, "Reading the recovery key from stdin...")
	rawKey, err := readRecoveryKeyFromStdin()
	if err != nil {
		return err
	}
	defer clear(rawKey)
	passphrase := &passphraseOnce{src: restartChainPassphrase}
	defer passphrase.wipe()
	if err := passphrase.preloadStream(cfg); err != nil {
		return err
	}
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck
	if lockBypass != "" {
		return fmt.Errorf("restart-chain runs only under the exclusive database lock (stop the server and every other admin command); --force is refused: %s", lockBypass)
	}
	key, _, err := deriveCheckpointKeyWith(cfg, passphrase.resolve)
	if err != nil {
		return err
	}
	defer crypto.WipeBytes(key)
	if err := withUsableStorage(cfg, func(st corestorage.Storage) error {
		id.RecoveryKeyGeneration, err = restartRecoveryKeyGeneration(cmd.Context(), st, string(rawKey))
		return err
	}); err != nil {
		return err
	}
	db, witness, err := openRestartChainDB(cfg)
	if err != nil {
		return err
	}
	defer db.Close() //nolint:errcheck
	return restartChain(cmd.Context(), db, key, witness, id)
}

// restartRecoveryKeyGeneration refuses unless rawKey is the install's current
// recovery key and returns its generation (stored in the record).
func restartRecoveryKeyGeneration(ctx context.Context, st corestorage.Storage, rawKey string) (int, error) {
	if err := checkRepairRecoveryKey(ctx, st, rawKey); err != nil {
		return 0, err
	}
	rec, _, err := st.GetRecoveryKeyRecord(ctx)
	if err != nil {
		return 0, fmt.Errorf("read the recovery-key record: %w", err)
	}
	return rec.KeyVersion, nil
}

// openRestartChainDB opens the configured database for the offline verifier
// (the caller holds the exclusive lock) and names its witness file (SQLite
// only; "" for PostgreSQL).
func openRestartChainDB(cfg *config.Config) (*auditverify.DB, string, error) {
	if isPostgresStorage(cfg) {
		cc, err := config.ResolvePostgresConnConfig(&cfg.Storage.Database)
		if err != nil {
			return nil, "", err
		}
		db, err := auditverify.OpenPostgresConfig(cc)
		if err != nil {
			return nil, "", fmt.Errorf("open configured postgres database: %w", err)
		}
		return db, "", nil
	}
	dbPath, err := configuredSQLiteDatabaseFile(cfg)
	if err != nil {
		return nil, "", err
	}
	db, err := auditverify.OpenSQLiteReadOnlyInPlace(dbPath)
	if err != nil {
		return nil, "", fmt.Errorf("open configured database %q: %w", dbPath, err)
	}
	return db, witnessPathForDatabase(dbPath), nil
}

// restartChain plans the restart, prints the plan and its digest, and writes
// nothing.
func restartChain(ctx context.Context, db *auditverify.DB, key []byte, witness string, id auditverify.RestartIdentity) error {
	if ctx == nil {
		ctx = context.Background()
	}
	rollback := "none"
	if witness != "" {
		if _, err := os.Stat(witness); err == nil {
			rollback = "witness"
		} else {
			witness = ""
		}
	}
	if rollback == "none" && !restartChainNoAnchorAck {
		return fmt.Errorf("nothing here detects a database rolled back to before the restart (no SQLite witness file): " +
			"re-run with --no-anchor-dir-acknowledged to plan with rollback_check none")
	}
	fmt.Fprintln(os.Stderr, "Verifying the audit chain under the checkpoint key (this walks every row)...")
	p, err := auditverify.PlanRestart(ctx, db, auditverify.Options{CheckpointKey: key, WitnessPath: witness}, restartChainExpectFirst)
	if err != nil {
		return err
	}
	p.RollbackCheck = rollback
	id.At = time.Now()
	if p.Record(id) == nil {
		return fmt.Errorf("the restart record this plan builds is not well formed: nothing was written")
	}
	for _, line := range describeRestartPlan(p) {
		fmt.Println(line)
	}
	digest := p.Digest()
	if restartChainConfirm && restartChainPlanDigest != digest {
		return fmt.Errorf("nothing was written: the chain changed since the plan run (plan digest %s, not %s); read the plan above", digest, restartChainPlanDigest)
	}
	return fmt.Errorf("nothing was written: writing a segment restart needs the server's segment walk (ADR-134 FORMAT-2), not in this release")
}

// describeRestartPlan is the plan the operator reads (ADR-134 §4.2).
func describeRestartPlan(p *auditverify.RestartPlan) []string {
	c := p.Closed
	out := []string{
		fmt.Sprintf("Segment restart #%d (seal record #%d): closes segment %d, ids #%d..#%d, and opens segment %d.",
			p.Segment-1, p.Seq, p.Segment-1, c.From.ID, c.Tail.ID, p.Segment),
		fmt.Sprintf("  closed: %d rows, rows digest %s, tail #%d entry hash %s", c.Rows, c.RowsDigest, c.Tail.ID, c.Tail.EntryHash),
		fmt.Sprintf("  breaks: %d (first #%d)", c.BreakCount, p.FirstBrokenID),
	}
	const shown = 20
	for i, b := range c.Breaks {
		if i == shown {
			out = append(out, fmt.Sprintf("    ... %d more listed in the record", len(c.Breaks)-shown))
			break
		}
		out = append(out, fmt.Sprintf("    #%d %s", b.ID, b.Kind))
	}
	if c.PurgedBefore > 0 {
		out = append(out, fmt.Sprintf("  purged before the segment: %d events (signed retention anchor)", c.PurgedBefore))
	}
	out = append(out,
		fmt.Sprintf("  rollback check: %s", p.RollbackCheck),
		"  not checked in this release: whether a signed artifact still pins a modified row's original hash (ADR-134 F7)",
		"Plan digest: "+p.Digest())
	return out
}
