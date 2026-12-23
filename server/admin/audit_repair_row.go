// audit_repair_row.go implements `keyorix-server admin audit repair-row` (ADR
// draft docs/adr-draft-audit-modified-row-repair.md, option B, §5.1-5.3;
// #4824): the offline way to put an audit row that was changed after it was
// written back to its proven original, so that checkpoints resume.
// The chain reads REPAIRED from then on (exit 5), never valid.
//
// Offline only, as accept-loss: the exclusive database lock (--force refused)
// and the master passphrase (the checkpoint key), plus the local recovery key
// from stdin and two different names, --operator and --approver. The names are
// typed, not authenticated, and admin recovery-key rotate needs neither the old
// key nor the passphrase, so custody is one secret, the passphrase; the help
// says so. There is no online route: no HTTP or gRPC handler reaches
// internal/core's PlanAuditRowRepair or RepairAuditRows, and the row writer is a
// method of the local store only (TestRepairRow_NoOnlineRoute). All verification and every
// write is internal/core's (audit_seal_repair*.go); this file resolves flags,
// reads the original copy, prints the plan and asks for --confirm.
package admin

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/spf13/cobra"
)

var (
	repairRowIDs         []uint
	repairRowOriginal    string
	repairRowOperator    string
	repairRowApprover    string
	repairRowReason      string
	repairRowEvidence    string
	repairRowRecoveryKey string
	repairRowConfirm     bool
	repairRowResumeSeal  string
	repairRowPassphrase  crypto.PassphraseSource
)

var repairRowCmd = &cobra.Command{
	Use:   "repair-row",
	Short: "Restore audit rows modified after they were written from a proven original copy; the chain reads repaired, never valid",
	Long: `Puts audit events that were changed after they were written (an UPDATE of
audit_events, or a rewrite with a recomputed hash) back to their original bytes,
so that the rows written from now on are certified again (a broken chain refuses
every checkpoint). The modified bytes are kept in a signed repair record.

Run it with the server stopped: it takes the exclusive database lock (--force is
refused), the master passphrase and the local recovery key (--recovery-key -, read
from stdin; pass the passphrase with --passphrase-fd or --passphrase-file then).
--operator and --approver must be two different names. They are typed, not
authenticated. What the inputs prove: whoever ran the repair had the master
passphrase (without it nothing is signed) and a valid recovery key. What they do
not prove: that two people took part. 'admin recovery-key rotate' asks for neither
the old recovery key nor the passphrase, so one person with a shell on the host
and the passphrase can rotate the recovery key, receive a valid one, and run the
repair alone with two typed names. That can be noticed afterwards: a rotation
writes an admin.recovery_key.rotated event ("rotated the recovery key (now
generation N)") into the audit chain and notifies every admin. The record stores
both names and the host user.

It verifies first and refuses, writing nothing:
  - an id that is missing (a lost row: admin audit accept-loss), audit control
    evidence (system.audit_* events), inside or on the edge of an earlier seal, or
    already repaired;
  - a row no signed artifact pins (a checkpoint, the high-water mark, the
    verification state, the retention anchor, the host witness, an earlier seal):
    its original hash cannot be proven;
  - an --original copy whose row does not recompute to the certified hash
    (store.ComputeAuditEntryHash): "this copy is not the original either";
  - a walk that, with the named rows replaced by their originals, still breaks:
    name every modified row (repeat --modified-id).

--original is an 'admin backup' archive, a SQLite database file copy, a plain-format
pg_dump (pg_restore -f converts a custom-format one), or a JSON row export (one
object, an array or NDJSON; audit_events rows keyed by Go field names, or the
canonical form a repair record keeps). The copy's own trust does not matter: the
hash match is the proof for every column the entry hash covers. It does not cover
machine_identity_id or request_id, so those keep their current values (the plan
names a machine_identity_id the copy holds differently). Its SHA-256 is recorded.

It prints, per row, the certified hash and the artifact that pins it, the current
(modified) and the original bytes field by field, and writes nothing without
--confirm. With --confirm it writes, in this order: the repair record, the original
bytes back into each row, ONE in-chain system.audit_row_repaired event, a fresh
checkpoint and high-water mark, and the verification state. If it stops part way
the chain reads broken until the repair is completed: run the command again
without --confirm, with the same --original and --modified-id, read the plan, and
only if you started that repair complete it with --resume-seal <digest> --confirm.

Afterwards the status reads not_proven until a full verification completes, then
repaired; 'verify-audit' exits 5 (REPAIRED). It is never valid again.

--reason, --operator and --approver are stored in the audit chain and the record:
put no secrets in them. --evidence-sha256 is the SHA-256 of the evidence you keep
(the database file or dump taken before running this, the 'verify-audit --json'
report).

Exit codes: 0 repaired, 1 refused or failed (nothing written unless it says so).`,
	RunE: runRepairRow,
}

func init() {
	f := repairRowCmd.Flags()
	f.UintSliceVar(&repairRowIDs, "modified-id", nil, "The id of an audit event modified after it was written (repeat for several)")
	f.StringVar(&repairRowOriginal, "original", "", "A copy holding the original rows: an admin backup archive, a SQLite file copy, a plain pg_dump or a JSON row export")
	f.StringVar(&repairRowOperator, "operator", "", "Name of the person running the repair (stored in the audit chain; required)")
	f.StringVar(&repairRowApprover, "approver", "", "Name of the person approving the repair (stored in the audit chain; required, not the operator; typed, not authenticated)")
	f.StringVar(&repairRowReason, "reason", "", "Why, with the incident or ticket reference (stored in the audit chain, no secrets; required)")
	f.StringVar(&repairRowEvidence, "evidence-sha256", "", "SHA-256 (hex) of the evidence kept: the database file or dump, the verify-audit --json report (required)")
	f.StringVar(&repairRowRecoveryKey, "recovery-key", "", `Must be "-": the recovery key is read from stdin (required)`)
	f.BoolVar(&repairRowConfirm, "confirm", false, "Write the repair (without it, only print the plan)")
	f.StringVar(&repairRowResumeSeal, "resume-seal", "", "Complete an unfinished repair: the record digest its plan prints (required for a resume, even with --confirm)")
	registerPassphraseFlags(repairRowCmd, &repairRowPassphrase)
	auditCmd.AddCommand(repairRowCmd)
}

// repairRowFlags validates the flags (before any passphrase or key read).
func repairRowFlags() (core.AuditRowRepairRequest, error) {
	req := core.AuditRowRepairRequest{IDs: repairRowIDs, Operator: strings.TrimSpace(repairRowOperator), Approver: strings.TrimSpace(repairRowApprover),
		OSUser: hostOperator(), Reason: strings.TrimSpace(repairRowReason), Evidence: strings.ToLower(repairRowEvidence),
		ResumeSeal: strings.ToLower(repairRowResumeSeal), Hash: store.ComputeAuditEntryHash}
	switch {
	case req.Operator == "":
		return req, fmt.Errorf("--operator is required")
	case req.Approver == "":
		return req, fmt.Errorf("--approver is required: the name of the person approving the repair (typed, not authenticated)")
	case strings.EqualFold(req.Operator, req.Approver):
		return req, fmt.Errorf("--operator and --approver must be two different names, meant for two different people (the names are typed, not authenticated)")
	case req.Reason == "":
		return req, fmt.Errorf("--reason is required (an incident or ticket reference; it is stored, so no secrets)")
	case core.AuditLossTextProblem(req.Operator, req.Reason) != "":
		return req, fmt.Errorf("%s", core.AuditLossTextProblem(req.Operator, req.Reason))
	case core.AuditLossTextProblem(req.Approver, "") != "":
		return req, fmt.Errorf("%s", strings.Replace(core.AuditLossTextProblem(req.Approver, ""), "--operator", "--approver", 1))
	case !sha256HexRE.MatchString(repairRowEvidence):
		return req, fmt.Errorf("--evidence-sha256 must be the 64-hex-digit SHA-256 of the evidence you keep (for example: shasum -a 256 secrets.db.bak)")
	case repairRowResumeSeal != "" && !sha256HexRE.MatchString(repairRowResumeSeal):
		return req, fmt.Errorf("--resume-seal must be the 64-hex-digit record digest the plan of the unfinished repair prints")
	case repairRowRecoveryKey != "-":
		return req, fmt.Errorf(`--recovery-key must be exactly "-": the recovery key is read from stdin, never passed as a value`)
	case repairRowPassphrase.Stdin || (repairRowPassphrase.FDSet && repairRowPassphrase.FD == 0):
		return req, fmt.Errorf("the recovery key is read from stdin, so the master passphrase cannot be: pass it with --passphrase-fd (not 0) or --passphrase-file")
	case repairRowOriginal == "" && repairRowResumeSeal == "":
		return req, fmt.Errorf("--original is required: a copy holding the original rows (an admin backup archive, a SQLite copy, a plain pg_dump or a JSON row export)")
	case repairRowOriginal != "" && len(repairRowIDs) == 0:
		return req, fmt.Errorf("name each modified row with --modified-id")
	}
	return req, nil
}

func runRepairRow(cmd *cobra.Command, args []string) error {
	req, err := repairRowFlags()
	if err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if !cfg.Storage.Encryption.Enabled {
		return fmt.Errorf("storage.encryption is not enabled, so no checkpoint key exists to sign the repair with")
	}
	fmt.Fprintln(os.Stderr, "Reading the recovery key from stdin...")
	rawKey, err := readRecoveryKeyFromStdin()
	if err != nil {
		return err
	}
	defer clear(rawKey)
	if req, err = withRepairOriginal(req); err != nil {
		return err
	}
	passphrase := &passphraseOnce{src: repairRowPassphrase}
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
		return fmt.Errorf("repair-row runs only under the exclusive database lock (stop the server and every other admin command); --force is refused: %s", lockBypass)
	}
	key, kid, err := deriveCheckpointKeyWith(cfg, passphrase.resolve)
	if err != nil {
		return err
	}
	defer crypto.WipeBytes(key)
	return withUsableStorage(cfg, func(st corestorage.Storage) error {
		if err := checkRepairRecoveryKey(cmd.Context(), st, string(rawKey)); err != nil {
			return err
		}
		return repairRow(cmd.Context(), cfg.Storage.Type, cfg.Storage.Database.Path, st, key, kid, req)
	})
}

// withRepairOriginal reads the named rows from --original into req.
func withRepairOriginal(req core.AuditRowRepairRequest) (core.AuditRowRepairRequest, error) {
	if repairRowOriginal == "" {
		return req, nil
	}
	fmt.Fprintf(os.Stderr, "Reading the original rows from %s...\n", repairRowOriginal)
	o, err := readRepairOriginal(repairRowOriginal, repairRowIDs)
	if err != nil {
		return req, err
	}
	req.Originals, req.Source, req.SourceDigest = o.Rows, o.describe(), o.Digest
	return req, nil
}

// checkRepairRecoveryKey refuses unless rawKey is the install's current
// recovery key. Keyless admin recovery does not apply: a repair always needs
// the second secret.
func checkRepairRecoveryKey(ctx context.Context, st corestorage.Storage, rawKey string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	rec, found, err := st.GetRecoveryKeyRecord(ctx)
	if err != nil {
		return fmt.Errorf("read the recovery-key record: %w", err)
	}
	if !found {
		return fmt.Errorf("no recovery key has been generated on this install: a repair needs it (run `keyorix-server admin recovery-key rotate` first; keyless admin recovery does not apply to repair-row)")
	}
	if !recoverykey.Verify(rawKey, rec.KeyHash) {
		return fmt.Errorf("the recovery key does not match: nothing was written")
	}
	return nil
}

// auditRowRestorerOf is the row writer of st: the local store's
// RestoreAuditEventRow, which no storage interface carries.
func auditRowRestorerOf(st corestorage.Storage) (core.AuditRowRestorer, error) {
	w, ok := st.(interface {
		RestoreAuditEventRow(ctx context.Context, original *models.AuditEvent) error
	})
	if !ok {
		return nil, fmt.Errorf("this storage (%T) cannot write an audit row back: repair-row needs direct database access on the server host", st)
	}
	return w.RestoreAuditEventRow, nil
}

// repairRow plans, prints and (with --confirm) writes the repair.
func repairRow(ctx context.Context, storageType, dbPath string, st corestorage.Storage, key []byte, kid string, req core.AuditRowRepairRequest) error {
	if ctx == nil {
		ctx = context.Background()
	}
	restore, err := auditRowRestorerOf(st)
	if err != nil {
		return err
	}
	c := core.NewKeyorixCore(st)
	c.SetAuditCheckpointKey(key, kid)
	if storageType == "local" || storageType == "sqlite" {
		c.SetAuditHighWaterWitnessPath(witnessPathForDatabase(dbPath))
	}
	fmt.Fprintln(os.Stderr, "Verifying the audit chain under the checkpoint key (this walks every row)...")
	plan, err := c.PlanAuditRowRepair(ctx, req)
	if err != nil {
		return err
	}
	for _, line := range plan.Describe() {
		fmt.Println(line)
	}
	if plan.Resume && req.ResumeSeal == "" {
		return fmt.Errorf("nothing was written: this completes the unfinished repair seal #%d; read the plan above and, only if you started that repair, re-run with --resume-seal %s --confirm", plan.Seq, plan.ResumeDigest)
	}
	if !repairRowConfirm {
		return fmt.Errorf("nothing was written: re-run with --confirm to repair")
	}
	fmt.Fprintln(os.Stderr, "Writing the repair record, the original rows, the audit event, a fresh checkpoint and the verification state...")
	res, err := c.RepairAuditRows(ctx, plan, restore)
	if err != nil {
		next := "run this command again without --confirm, with the same --original and --modified-id, read the plan and complete it with the --resume-seal digest it prints"
		if d := plan.RecordDigest(); d != "" {
			next = fmt.Sprintf("run this command again without --confirm, with the same --original and --modified-id, check that it shows record digest %s, then complete it with --resume-seal %s --confirm", d, d)
		}
		return fmt.Errorf("%w (if part of it was written, the chain reads broken until the repair is completed: %s)", err, next)
	}
	fmt.Printf("Repaired: seal #%d (record %s). New checkpoint #%d certifies %d events through #%d.\n",
		res.Seq, res.Digest, res.Checkpoint.ID, res.Checkpoint.ChainedEvents, res.Checkpoint.HeadID)
	fmt.Println("Next: start the server. The status reads not_proven until a full verification completes, then repaired;")
	fmt.Println("'keyorix-server admin verify-audit --checkpoint-key-file <key>' now exits 5 (REPAIRED). Export a fresh")
	fmt.Println("anchor with 'keyorix-server admin audit export-checkpoint' and keep it with the evidence.")
	return nil
}
