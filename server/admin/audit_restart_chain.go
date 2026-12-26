// audit_restart_chain.go implements `keyorix-server admin audit restart-chain`
// (ADR-134 §4.2-4.3, AUDIT-RESTART-CMD-1, #4824): the offline way to end a
// tamper alarm on a chain whose modified rows have no original, by closing the
// current segment with a signed commitment to it and opening a new one. The
// chain then reads RESTARTED (exit 7), never valid.
//
// It verifies with the offline verifier, refuses every chain §4.3 refuses, and
// prints the plan and its digest (auditverify.PlanRestart). --confirm with that
// digest signs the version 3 record and has the core write it (§4.4,
// AUDIT-RESTART-CMD-2, core.ApplyAuditSegmentRestart): the record and the
// genesis row in one transaction (store.AppendAuditSegmentRestart), then the
// checkpoint, high-water mark and witness, the anchor publication (a failure
// is a WARNING) and the verification state. A crash after the first step
// leaves the restart unfinished, read BROKEN; --resume-seal <digest> completes
// it (core.ResumeAuditSegmentRestart).
//
// Offline only, as repair-row: the exclusive database lock (--force refused),
// the master passphrase (the checkpoint key), the local recovery key from stdin
// and two different typed names. There is no online route: no HTTP or gRPC
// handler reaches it (TestRestartChain_NoOnlineRoute).
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/storage/store"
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
	restartChainResumeSeal  string
	restartChainPassphrase  crypto.PassphraseSource
)

var restartChainCmd = &cobra.Command{
	Use:   "restart-chain",
	Short: "Restart the audit chain in a new segment when its modified rows have no original",
	Long: `Plans closing the current segment of a broken audit chain with a signed
commitment to it, byte for byte, and opening a new segment, so that the rows
written from then on are certified again. Use it only when the modified rows have
no original copy (with one, use 'admin audit repair-row'; for lost rows, 'admin
audit accept-loss'). After a restart the chain reads restarted, never valid.

Without --confirm it verifies, prints the plan and its digest, and writes
nothing. --confirm --plan <digest> writes it: the signed restart record and the
new segment's genesis row in one transaction, then a fresh checkpoint, the
high-water mark and the SQLite witness, the anchor publication
(audit.anchor_publication.dir; a failure is a WARNING, the restart stands) and
the verification state. If it stops after the first write, the chain reads
broken naming the record digest: --resume-seal <digest> completes it, certifying
the rows written in between (with --recovery-key - and the passphrase only).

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

While a restart is unfinished, a new one is refused unless the new segment is
itself broken (then the new record closes it).

Exit codes: 0 restarted or resumed; 1 refused or plan printed (nothing written),
or the write stopped part way (the error names the --resume-seal digest).`,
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
	f.BoolVar(&restartChainConfirm, "confirm", false, "Write the restart")
	f.StringVar(&restartChainPlanDigest, "plan", "", "The plan digest the plan run printed (required with --confirm)")
	f.StringVar(&restartChainResumeSeal, "resume-seal", "", "Complete the unfinished restart whose record digest this is (the other plan flags are not used)")
	registerPassphraseFlags(restartChainCmd, &restartChainPassphrase)
	auditCmd.AddCommand(restartChainCmd)
}

// restartChainFlags validates the flags (before any passphrase or key read).
// A --resume-seal run needs only the recovery key and the passphrase.
func restartChainFlags() (auditverify.RestartIdentity, error) {
	id := auditverify.RestartIdentity{Operator: strings.TrimSpace(restartChainOperator), Approver: strings.TrimSpace(restartChainApprover),
		OSUser: hostOperator(), Reason: strings.TrimSpace(restartChainReason), Evidence: strings.ToLower(restartChainEvidence)}
	id.Host, _ = os.Hostname()
	switch {
	case restartChainRecoveryKey != "-":
		return id, fmt.Errorf(`--recovery-key must be exactly "-": the recovery key is read from stdin, never passed as a value`)
	case restartChainPassphrase.Stdin || (restartChainPassphrase.FDSet && restartChainPassphrase.FD == 0):
		return id, fmt.Errorf("the recovery key is read from stdin, so the master passphrase cannot be: pass it with --passphrase-fd (not 0) or --passphrase-file")
	case restartChainResumeSeal != "" && !sha256HexRE.MatchString(restartChainResumeSeal):
		return id, fmt.Errorf("--resume-seal must be the 64-hex-digit record digest the unfinished restart names")
	case restartChainResumeSeal != "" && (restartChainConfirm || restartChainPlanDigest != "" || restartChainExpectFirst != 0):
		return id, fmt.Errorf("--resume-seal completes an unfinished restart: drop --confirm, --plan and --expect-first-broken-id")
	case restartChainResumeSeal != "":
		return id, nil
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
	key, kid, err := deriveCheckpointKeyWith(cfg, passphrase.resolve)
	if err != nil {
		return err
	}
	defer crypto.WipeBytes(key)
	return withUsableStorage(cfg, func(st corestorage.Storage) error {
		id.RecoveryKeyGeneration, err = restartRecoveryKeyGeneration(cmd.Context(), st, string(rawKey))
		if err != nil {
			return err
		}
		db, witness, err := openRestartChainDB(cfg)
		if err != nil {
			return err
		}
		defer db.Close() //nolint:errcheck
		return restartChain(cmd.Context(), db, key, restartChainTarget{st: st, kid: kid, witness: witness, anchorDir: cfg.Audit.AnchorPublication.Dir}, id)
	})
}

// restartChainTarget is where the restart is written: the store, the
// checkpoint key's version, the SQLite witness file ("" for PostgreSQL) and
// the anchor publication directory ("" when off).
type restartChainTarget struct {
	st        corestorage.Storage
	kid       string
	witness   string
	anchorDir string
}

// core is the offline core that writes the restart, keyed and witnessed as
// the server is.
func (t restartChainTarget) core(key []byte) *core.KeyorixCore {
	c := core.NewKeyorixCore(t.st)
	c.SetAuditCheckpointKey(key, t.kid)
	if t.witness != "" {
		c.SetAuditHighWaterWitnessPath(t.witness)
	}
	if t.anchorDir != "" {
		c.SetAuditAnchorPublisher(auditanchor.New(t.anchorDir))
	}
	return c
}

// auditSegmentRestartWriterOf is the store's one-transaction writer of the
// record and the genesis row (local storage only, by design not on the
// storage interface).
func auditSegmentRestartWriterOf(st corestorage.Storage) (core.AuditSegmentRestartWriter, error) {
	w, ok := st.(interface {
		AppendAuditSegmentRestart(ctx context.Context, r *store.AuditSegmentRestart) (uint, error)
	})
	if !ok {
		return nil, fmt.Errorf("this storage (%T) cannot write a segment restart: restart-chain needs direct database access on the server host", st)
	}
	return func(ctx context.Context, r core.AuditSegmentRestartWrite) (uint, error) {
		return w.AppendAuditSegmentRestart(ctx, &store.AuditSegmentRestart{OldSeals: r.OldSeals, OldFound: r.OldFound, NewSeals: r.NewSeals,
			DeploymentID: r.DeploymentID, Segment: r.Segment, RecordDigest: r.RecordDigest, At: r.At})
	}, nil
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

// restartChain plans the restart and prints the plan and its digest; with
// --confirm and that digest it writes the restart, with --resume-seal it
// completes an unfinished one.
func restartChain(ctx context.Context, db *auditverify.DB, key []byte, t restartChainTarget, id auditverify.RestartIdentity) error {
	if ctx == nil {
		ctx = context.Background()
	}
	write, err := auditSegmentRestartWriterOf(t.st)
	if err != nil {
		return err
	}
	c := t.core(key)
	pending, err := c.AuditSegmentRestartUnfinished(ctx)
	if err != nil {
		return err
	}
	if restartChainResumeSeal != "" {
		if pending == nil {
			return fmt.Errorf("nothing was written: no segment restart is unfinished, there is nothing to resume")
		}
		fmt.Fprintln(os.Stderr, "Completing the unfinished segment restart: a fresh checkpoint, the high-water mark, the witness and the verification state...")
		res, err := c.ResumeAuditSegmentRestart(ctx, restartChainResumeSeal)
		if err != nil {
			return withRestartResumeCommand(err)
		}
		return printRestartResult(res, t.anchorDir, "Resumed")
	}
	if pending != nil && !pending.NewSegmentBroken && pending.CompletedAt != 0 {
		return fmt.Errorf("nothing was written: segment restart #%d (seal #%d) completed at audit event #%d, but the persisted verification state no longer carries it (an older row put back over the completed restart, or the row removed) and its segment %d walks cleanly; find out who restored it, then certify it again with --resume-seal %s",
			pending.Segment-1, pending.Seq, pending.CompletedAt, pending.Segment, pending.Digest)
	}
	if pending != nil && !pending.NewSegmentBroken {
		return fmt.Errorf("nothing was written: segment restart #%d (seal #%d) is unfinished and its segment %d walks cleanly; complete it with --resume-seal %s",
			pending.Segment-1, pending.Seq, pending.Segment, pending.Digest)
	}
	rollback := "none"
	witness := t.witness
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
	id.At = time.Now().UTC()
	rec := p.Record(id)
	if rec == nil {
		return fmt.Errorf("the restart record this plan builds is not well formed: nothing was written")
	}
	for _, line := range describeRestartPlan(p) {
		fmt.Println(line)
	}
	digest := p.Digest()
	if !restartChainConfirm {
		return fmt.Errorf("nothing was written: read the plan above and re-run with --confirm --plan %s to restart", digest)
	}
	if restartChainPlanDigest != digest {
		return fmt.Errorf("nothing was written: the chain changed since the plan run (plan digest %s, not %s); read the plan above", digest, restartChainPlanDigest)
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode the restart record: %w (nothing was written)", err)
	}
	fmt.Fprintln(os.Stderr, "Writing the restart record and the genesis row, a fresh checkpoint, the high-water mark and the verification state...")
	res, err := c.ApplyAuditSegmentRestart(ctx, auditverify.SignSealLine(payload, key, t.kid), write)
	if err != nil {
		if errors.Is(err, core.ErrAuditRestartRefused) {
			return err
		}
		if _, ok := errors.AsType[*core.AuditSegmentRestartIncomplete](err); ok {
			return withRestartResumeCommand(err)
		}
		return fmt.Errorf("%w (nothing was written: the restart record and the genesis row are one transaction)", err)
	}
	return printRestartResult(res, t.anchorDir, "Restarted")
}

// withRestartResumeCommand adds to err, when it is a restart that stopped
// after its record was written, the command that completes it: this run's
// --config and passphrase flags, the record digest, the recovery key on stdin.
func withRestartResumeCommand(err error) error {
	var inc *core.AuditSegmentRestartIncomplete
	if !errors.As(err, &inc) {
		return err
	}
	cmd := "keyorix-server admin audit restart-chain"
	if configPathFlag != "" {
		cmd += " --config " + configPathFlag
	}
	cmd += " --recovery-key - --resume-seal " + inc.Digest
	switch {
	case restartChainPassphrase.FilePath != "":
		cmd += " --passphrase-file " + restartChainPassphrase.FilePath
	case restartChainPassphrase.FDSet:
		cmd += fmt.Sprintf(" --passphrase-fd %d", restartChainPassphrase.FD)
	}
	return fmt.Errorf("%w\nThe restart record was written: complete the restart (with the server still stopped) by running\n  %s < recovery.key", err, cmd)
}

// printRestartResult is ADR-134 §4.5's output of a completed restart.
func printRestartResult(res *core.AuditSegmentRestartResult, anchorDir, verb string) error {
	fmt.Printf("%s: segment restart seal #%d (record %s) closed segment %d (#%d..#%d) and opened segment %d.\n",
		verb, res.Seq, res.Digest, res.Segment-1, res.ClosedFrom, res.ClosedTail, res.Segment)
	if res.GenesisID != 0 {
		fmt.Printf("  genesis row: audit event #%d\n", res.GenesisID)
	}
	fmt.Printf("  new checkpoint #%d certifies %d events through #%d\n", res.Checkpoint.ID, res.Checkpoint.ChainedEvents, res.Checkpoint.HeadID)
	switch {
	case res.CompletionID != 0:
		fmt.Printf("  completion recorded: audit event #%d (system.audit_chain_restart_completed)\n", res.CompletionID)
	case res.CompletionProblem != "":
		fmt.Printf("WARNING: the restart stands, but its completion is not recorded in the audit chain: %s.\n", res.CompletionProblem)
	}
	switch {
	case res.AnchorPath != "":
		fmt.Printf("Published the new checkpoint to %s (audit.anchor_publication.dir).\n", res.AnchorPath)
	case res.AnchorProblem != "":
		fmt.Printf("WARNING: the new checkpoint was NOT published to %s (audit.anchor_publication.dir): %s.\n", anchorDir, res.AnchorProblem)
		fmt.Printf("  Until an anchor of it is there, a restore or rollback to before this restart is not detected from that directory: fix the directory and run\n")
		fmt.Printf("  keyorix-server admin audit export-checkpoint --output %s\n", filepath.Join(anchorDir, fmt.Sprintf("anchor-restart-%d-%d.json", res.Seq, res.Checkpoint.ChainedEvents)))
	}
	fmt.Println("Next: start the server. The chain reads restarted, never valid again;")
	fmt.Println("'keyorix-server admin verify-audit --checkpoint-key-file <key>' now exits 7 (RESTARTED). Keep the evidence")
	fmt.Println("whose SHA-256 the record holds, and export a fresh anchor with 'keyorix-server admin audit export-checkpoint'.")
	return nil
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
