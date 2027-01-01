// audit_accept_loss.go implements `keyorix-server admin audit accept-loss`
// (docs/design-audit-reseal-options.md option A, the constraints of
// docs/design/recovery-options.md §2): the audited, key-holder way to accept a
// genuine, proven loss of audit rows, so that integrity protection of the rows
// written from now on resumes. The chain is reported "sealed" from then on,
// never valid again.
//
// Offline only: it takes the exclusive database lock (refusing --force) and the
// master passphrase, from which the checkpoint key is derived. A database
// writer or an API token cannot run it. All verification and every write is
// internal/core's (audit_seal_accept.go); this file resolves flags, prints the
// plan and asks for --confirm.
package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/spf13/cobra"
)

var (
	acceptLossBrokenIDs    []uint
	acceptLossOperator     string
	acceptLossReason       string
	acceptLossEvidence     string
	acceptLossAnchorFile   string
	acceptLossAnchorSHA256 string
	acceptLossConfirm      bool
	acceptLossResumeSeal   string
	acceptLossAnchorDirs   []string
	acceptLossPassphrase   crypto.PassphraseSource
)

var sha256HexRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

var acceptLossCmd = &cobra.Command{
	Use:   "accept-loss",
	Short: "Accept a proven loss of audit rows (seal the gap) so checkpoints resume; the chain reads sealed, never valid",
	Long: `Accepts a genuine, proven loss of audit events, recorded with the checkpoint key,
so that the rows written from now on are certified again (a broken chain refuses
every checkpoint, so new tampering would no longer be notarised).

Run it with the server stopped: it takes the exclusive database lock (--force is
refused) and the master passphrase. It verifies first and refuses anything that is
not a proven loss at exactly the ids you name with --first-broken-id:
  - a gap: the walk breaks at the first surviving row after the lost rows, that row
    is intact, and its prev_hash names a row that is gone (not an inserted row);
  - a truncation: the walk is clean, but the head a signed checkpoint, high-water
    mark or verification state certified is gone (name that head).
It refuses a modified row, the old pre-migration encoding (run the chain-encoding
migration), a key mismatch (follow the key-rotation runbook), an unauthenticated
store, an untrusted verification state (run a full verification) and an altered
earlier seal.

It prints what it will accept and writes nothing without --confirm. With --confirm
it writes, in this order: the seal record, ONE in-chain system.audit_loss_accepted
event, a fresh checkpoint and high-water mark of what survives, and the
verification state. If it stops part way, the chain reads broken until the
acceptance is completed: the error prints the record digest, so run the command
again without --confirm, read the plan (it says when the unfinished seal was
recorded, by whom and why, and prints the same digest), and only if you started
that acceptance complete it with --resume-seal <digest> --confirm. If you no longer
have the error, the plan is where to get the digest. A resume never writes without
--resume-seal: a seal you did not just run is a rollback of the database until
proven otherwise.

Afterwards every view reports the chain as "sealed": not_proven until a full
verification completes, then sealed (online status, posture, evidence pack;
'verify-audit' exits 4). It is never valid again: the lost rows are gone.

--reason and --operator are stored in the audit chain and the seal record: put no
secrets in them. --evidence-sha256 is the SHA-256 of the evidence you keep (the
database file or dump taken before running this, and the 'verify-audit --json'
report); compute it first. --anchor binds the acceptance to an 'export-checkpoint'
file taken after the lost rows existed (it must cover the lost range and is
authenticated with the checkpoint key); --anchor-sha256 records only the digest of
one kept elsewhere ('verify-audit --anchor <file>' compares the file with it later).

--anchor-dir (repeatable) reads every *.json 'export-checkpoint' file in a directory
kept outside the database (ADR-129); the configured audit.anchor_publication.dir is
read the same way whether or not --anchor-dir is given, and a flag never replaces it: the newest one that authenticates under the
current key and seal list counts in "certified before the loss", as the SQLite host
witness file does, so a cut tail it certifies must be named. Files signed under
another key version, from before an earlier accepted loss, or that do not parse are
listed, never trusted and never a refusal. A directory that is missing or unreadable,
or an anchor file in it that cannot be read, refuses; so does a configured directory
that holds no anchor while the trail records that publication was on
(system.audit_anchor_publication_enabled), and an anchor signed under
the current key but under a seal list this database does not hold (a rollback of the
database, or an altered file). With one directory per replica, copy each to this host
and pass each. The command never writes, renames or removes a file there: after the
acceptance, export a fresh anchor into each directory.

Exit codes: 0 accepted, 1 refused or failed (nothing written unless it says so).`,
	RunE: runAcceptLoss,
}

func init() {
	f := acceptLossCmd.Flags()
	f.UintSliceVar(&acceptLossBrokenIDs, "first-broken-id", nil, "The id where the walk breaks (the first row after the lost rows), or the missing certified head of a truncation; repeat for several gaps")
	f.StringVar(&acceptLossOperator, "operator", "", "Name of the person accepting the loss (stored in the audit chain; required)")
	f.StringVar(&acceptLossReason, "reason", "", "Why, with the incident or ticket reference (stored in the audit chain, no secrets; required)")
	f.StringVar(&acceptLossEvidence, "evidence-sha256", "", "SHA-256 (hex) of the evidence kept: the database file or dump, the verify-audit --json report (required)")
	f.StringVar(&acceptLossAnchorFile, "anchor", "", "An 'export-checkpoint' file taken after the lost rows existed: authenticated, must cover the lost range, measures the loss")
	f.StringVar(&acceptLossAnchorSHA256, "anchor-sha256", "", "SHA-256 of an anchor file kept elsewhere (recorded only; verify-audit --anchor <file> checks it later)")
	f.BoolVar(&acceptLossConfirm, "confirm", false, "Write the seal (without it, only print what would be accepted)")
	f.StringArrayVar(&acceptLossAnchorDirs, "anchor-dir", nil, "A directory of 'export-checkpoint' files kept outside the database: its newest authenticated anchor is a witness (repeatable, one per replica's directory; audit.anchor_publication.dir is read as well)")
	f.StringVar(&acceptLossResumeSeal, "resume-seal", "", "Complete an unfinished acceptance: the record digest its plan prints (required for a resume, even with --confirm)")
	registerPassphraseFlags(acceptLossCmd, &acceptLossPassphrase)
	auditCmd.AddCommand(acceptLossCmd)
}

func runAcceptLoss(cmd *cobra.Command, args []string) error {
	req, err := acceptLossRequest()
	if err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if !cfg.Storage.Encryption.Enabled {
		return fmt.Errorf("storage.encryption is not enabled, so no checkpoint key exists to seal with")
	}
	passphrase := &passphraseOnce{src: acceptLossPassphrase}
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
		return fmt.Errorf("accept-loss runs only under the exclusive database lock (stop the server and every other admin command); --force is refused: %s", lockBypass)
	}
	key, kid, err := deriveCheckpointKeyWith(cfg, passphrase.resolve)
	if err != nil {
		return err
	}
	defer crypto.WipeBytes(key)

	return withUsableStorage(cfg, func(store corestorage.Storage) error {
		return acceptLoss(cmd.Context(), cfg, store, key, kid, req)
	})
}

// acceptLossRequest validates the flags (before any passphrase prompt).
func acceptLossRequest() (core.AuditLossRequest, error) {
	req := core.AuditLossRequest{BrokenIDs: acceptLossBrokenIDs, Operator: strings.TrimSpace(acceptLossOperator),
		OSUser: hostOperator(), Reason: strings.TrimSpace(acceptLossReason), Evidence: strings.ToLower(acceptLossEvidence)}
	switch {
	case req.Operator == "":
		return req, fmt.Errorf("--operator is required")
	case req.Reason == "":
		return req, fmt.Errorf("--reason is required (an incident or ticket reference; it is stored, so no secrets)")
	case core.AuditLossTextProblem(req.Operator, req.Reason) != "":
		return req, fmt.Errorf("%s", core.AuditLossTextProblem(req.Operator, req.Reason))
	case !sha256HexRE.MatchString(acceptLossEvidence):
		return req, fmt.Errorf("--evidence-sha256 must be the 64-hex-digit SHA-256 of the evidence you keep (for example: shasum -a 256 secrets.db.bak)")
	case acceptLossAnchorSHA256 != "" && !sha256HexRE.MatchString(acceptLossAnchorSHA256):
		return req, fmt.Errorf("--anchor-sha256 must be a 64-hex-digit SHA-256")
	case acceptLossAnchorFile != "" && acceptLossAnchorSHA256 != "":
		return req, fmt.Errorf("pass --anchor or --anchor-sha256, not both")
	case acceptLossResumeSeal != "" && !sha256HexRE.MatchString(acceptLossResumeSeal):
		return req, fmt.Errorf("--resume-seal must be the 64-hex-digit record digest the plan of the unfinished acceptance prints")
	}
	req.ResumeSeal = strings.ToLower(acceptLossResumeSeal)
	req.AnchorDigest = strings.ToLower(acceptLossAnchorSHA256)
	if acceptLossAnchorFile != "" {
		data, err := secretenv.ReadRegularFile("audit anchor", acceptLossAnchorFile)
		if err != nil {
			return req, fmt.Errorf("--anchor: read %q: %w", acceptLossAnchorFile, err)
		}
		b, err := auditverify.ParseExternalAnchorBundle(data)
		if err != nil {
			return req, fmt.Errorf("--anchor: %w", err)
		}
		sum := sha256.Sum256(data)
		req.Anchor = &core.AuditLossAnchor{Digest: hex.EncodeToString(sum[:]), ChainedEvents: b.ChainedEvents, HeadID: uint(b.HeadID),
			HeadHash: b.HeadHash, KeyVersion: b.KeyVersion, Signature: b.Signature, DeploymentID: b.DeploymentID}
	}
	srcs, err := anchorDirSources("", acceptLossAnchorDirs)
	if err != nil {
		return req, err
	}
	dirs, err := readAcceptLossAnchorDirs(srcs)
	if err != nil {
		return req, err
	}
	req.AnchorDirs = dirs
	return req, nil
}

// withConfiguredAnchorDir puts the configured audit.anchor_publication.dir in
// front of the --anchor-dir directories (ADR-129 §5.1: read whether or not
// the flag is given; a flag naming it is not read twice). A configured
// directory that cannot be read refuses (readAcceptLossAnchorDirs); one that
// holds no anchor file refuses when the trail carries the publication marker
// (an empty directory is then evidence, as the server reads it at start).
func withConfiguredAnchorDir(ctx context.Context, cfg *config.Config, c *core.KeyorixCore, dirs []core.AuditAnchorDir) ([]core.AuditAnchorDir, error) {
	configured := cfg.Audit.AnchorPublication.Dir
	if configured == "" {
		return dirs, nil
	}
	configured = filepath.Clean(configured)
	var cd *core.AuditAnchorDir
	for i := range dirs {
		if dirs[i].Path == configured || sameDir(dirs[i].Path, configured) {
			cd = &dirs[i]
			break
		}
	}
	if cd == nil {
		read, err := readAcceptLossAnchorDirs([]anchorDirSource{{path: configured, label: config.AuditAnchorPublicationSettingName, configured: true}})
		if err != nil {
			return nil, err
		}
		dirs = append(read, dirs...)
		cd = &dirs[0]
	}
	if len(cd.Files) > 0 {
		return dirs, nil
	}
	marker, err := c.AuditAnchorPublicationMarkerID(ctx)
	if err != nil {
		return nil, fmt.Errorf("the anchor directory %s (%s) holds no anchor and the audit trail could not be searched for %s: %w",
			cd.Path, config.AuditAnchorPublicationSettingName, core.AuditAnchorPublicationMarkerEvent, err)
	}
	if marker != 0 {
		return nil, emptyConfiguredAnchorDirError(cd.Path, fmt.Sprintf("the audit trail or its signed retention anchor (marker event #%d)", marker))
	}
	return dirs, nil
}

// refuseAcceptLossWithoutOwnAnchor is ADR-127 B4 for accept-loss, the rule
// the server applies at start (internal/core readAuditAnchorDir): the
// configured directory holds files, none is signed under this database's
// checkpoint key version, and the trail carries the publication marker. An
// acceptance would publish a fresh anchor into that directory and so turn a
// replaced directory into a valid one. It runs after the plan, so a seal
// record that fails its signature is refused by the plan with its own reason
// (the server's untrusted-seal exception); the replaced-key window
// (replacedKeyWindow) is not refused, as the server reads it not_proven.
func refuseAcceptLossWithoutOwnAnchor(ctx context.Context, cfg *config.Config, c *core.KeyorixCore, store corestorage.Storage, ck auditCheckpointKey, dirs []core.AuditAnchorDir) error {
	configured := cfg.Audit.AnchorPublication.Dir
	if configured == "" {
		return nil
	}
	configured = filepath.Clean(configured)
	var cd *core.AuditAnchorDir
	for i := range dirs {
		if dirs[i].Path == configured || sameDir(dirs[i].Path, configured) {
			cd = &dirs[i]
			break
		}
	}
	if cd == nil || len(cd.Files) == 0 {
		return nil
	}
	foreignKIDs := map[string]bool{}
	for _, f := range cd.Files {
		if f.Anchor == nil {
			continue
		}
		if f.Anchor.KeyVersion == ck.version {
			return nil
		}
		foreignKIDs[f.Anchor.KeyVersion] = true
	}
	marker, err := c.AuditAnchorPublicationMarkerID(ctx)
	if err != nil {
		return fmt.Errorf("search the audit trail for %s: %w", core.AuditAnchorPublicationMarkerEvent, err)
	}
	if marker == 0 {
		return nil
	}
	inWindow, err := replacedKeyWindow(ck, foreignKIDs,
		func(key string) (string, bool, error) { return store.GetSystemMetadata(ctx, key) },
		func(digest string) (bool, error) {
			ev := auditAnchorRepublishedEvent
			evs, _, err := store.GetAuditLogs(ctx, &corestorage.AuditFilter{Action: &ev, PageSize: 100, Count: corestorage.AuditCountNone})
			if err != nil {
				return false, err
			}
			for _, e := range evs {
				if strings.Contains(e.Description, digest) {
					return true, nil
				}
			}
			return false, nil
		})
	if err != nil || inWindow {
		return err
	}
	return fmt.Errorf("%w: %w", core.ErrAuditLossRefused, noOwnAnchorConfiguredDirError(cd.Path, len(cd.Files), "this database's",
		fmt.Sprintf("the audit trail or its signed retention anchor (marker event #%d)", marker)))
}

// readAcceptLossAnchorDirs reads each anchor directory once (anchorDirSources
// has removed repeats). A missing or unreadable directory, or an anchor file
// that cannot be read, refuses, naming the path and where it was named.
func readAcceptLossAnchorDirs(srcs []anchorDirSource) ([]core.AuditAnchorDir, error) {
	var out []core.AuditAnchorDir
	for _, s := range srcs {
		fmt.Fprintf(os.Stderr, "Reading anchor directory %s (%s)...\n", s.path, s.label)
		d, err := auditverify.ReadAnchorDir(s.path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w (a configured witness that cannot be read is not treated as empty)", s.label, err)
		}
		cd := core.AuditAnchorDir{Path: d.Path, Ignored: d.Ignored}
		for _, f := range d.Files {
			af := core.AuditAnchorFile{Path: f.Path, Problem: f.Problem}
			if b := f.Bundle; b != nil {
				af.Anchor = &core.AuditLossAnchor{Digest: f.SHA256, ChainedEvents: b.ChainedEvents, HeadID: uint(b.HeadID),
					HeadHash: b.HeadHash, KeyVersion: b.KeyVersion, Signature: b.Signature, DeploymentID: b.DeploymentID}
			}
			cd.Files = append(cd.Files, af)
		}
		out = append(out, cd)
	}
	return out, nil
}

// acceptLossApplyError says how to finish after a failed apply. digest is the
// record the run was writing ("" when it never built one).
func acceptLossApplyError(err error, digest string) error {
	next := "then complete it with the --resume-seal it prints"
	if digest != "" {
		next = fmt.Sprintf("check that it shows record digest %s, then complete it with --resume-seal %s --confirm", digest, digest)
	}
	return fmt.Errorf("%w (if part of it was written, the chain reads broken until the acceptance is completed: run this command again without --confirm, read the plan, %s)", err, next)
}

// acceptLoss plans, prints and (with --confirm) writes the seal.
func acceptLoss(ctx context.Context, cfg *config.Config, store corestorage.Storage, key []byte, kid string, req core.AuditLossRequest) error {
	if ctx == nil {
		ctx = context.Background()
	}
	c := core.NewKeyorixCore(store)
	c.SetAuditCheckpointKey(key, kid)
	if cfg.Storage.Type == "local" || cfg.Storage.Type == "sqlite" {
		c.SetAuditHighWaterWitnessPath(witnessPathForDatabase(cfg.Storage.Database.Path))
	}
	dirs, err := withConfiguredAnchorDir(ctx, cfg, c, req.AnchorDirs)
	if err != nil {
		return err
	}
	req.AnchorDirs = dirs
	fmt.Fprintln(os.Stderr, "Verifying the audit chain under the checkpoint key (this walks every row)...")
	plan, err := c.PlanAuditLossAcceptance(ctx, req)
	if err != nil {
		return err
	}
	if err := refuseAcceptLossWithoutOwnAnchor(ctx, cfg, c, store, auditCheckpointKey{key: key, version: kid}, req.AnchorDirs); err != nil {
		return err
	}
	for _, line := range plan.Describe() {
		fmt.Println(line)
	}
	if len(req.AnchorDirs) == 0 && isPostgresStorage(cfg) {
		fmt.Println("  no anchor directory read: on this backend nothing outside the database certifies the trail, so a cut of the newest rows")
		fmt.Println("  together with their checkpoints is not measured; set audit.anchor_publication.dir, or pass --anchor-dir with the directory your export-checkpoint runs fill")
	}
	if plan.Resume && req.ResumeSeal == "" {
		return fmt.Errorf("nothing was written: this completes the unfinished seal #%d; read the plan above and, only if you started that acceptance, re-run with --resume-seal %s --confirm", plan.Seq, plan.ResumeDigest)
	}
	if !acceptLossConfirm {
		return fmt.Errorf("nothing was written: re-run with --confirm to accept this loss")
	}
	// The new checkpoint is published like a server's (L7): wired after the
	// plan, so the plan reads exactly the anchor directories it names.
	if dir := cfg.Audit.AnchorPublication.Dir; dir != "" {
		c.SetAuditAnchorPublisher(auditanchor.New(dir))
	}
	fmt.Fprintln(os.Stderr, "Writing the seal record, the audit event, a fresh checkpoint and the verification state...")
	res, err := c.AcceptAuditLoss(ctx, plan)
	if err != nil {
		return acceptLossApplyError(err, plan.RecordDigest())
	}
	fmt.Printf("Accepted: seal #%d (record %s). New checkpoint #%d certifies %d events through #%d.\n",
		res.Seq, res.Digest, res.Checkpoint.ID, res.Checkpoint.ChainedEvents, res.Checkpoint.HeadID)
	fmt.Println("Next: start the server. The status reads not_proven until a full verification completes, then sealed;")
	fmt.Println("'keyorix-server admin verify-audit --checkpoint-key-file <key>' now exits 4 (SEALED). Export a fresh")
	fmt.Println("anchor with 'keyorix-server admin audit export-checkpoint' and keep it with the evidence.")
	published := ""
	switch dir := cfg.Audit.AnchorPublication.Dir; {
	case res.AnchorPath != "":
		published = filepath.Clean(dir)
		fmt.Printf("Published the new checkpoint to %s (audit.anchor_publication.dir).\n", res.AnchorPath)
	case res.AnchorProblem != "":
		fmt.Printf("WARNING: the new checkpoint was NOT published to %s (audit.anchor_publication.dir): %s.\n", dir, res.AnchorProblem)
		fmt.Printf("  Until an anchor of it is there, a restore or rollback to before this seal is not detected from that directory: fix the directory and run\n")
		fmt.Printf("  keyorix-server admin audit export-checkpoint --output %s\n", filepath.Join(dir, fmt.Sprintf("anchor-seal-%d-%d.json", res.Seq, res.Checkpoint.ChainedEvents)))
	}
	for _, d := range req.AnchorDirs {
		if filepath.Clean(d.Path) == published {
			continue
		}
		fmt.Printf("Then export a fresh anchor into %s now: until you do, the newest anchor there is from before this seal\n", d.Path)
		fmt.Printf("  (keyorix-server admin audit export-checkpoint --output %s)\n", filepath.Join(d.Path, fmt.Sprintf("anchor-seal-%d-%d.json", res.Seq, res.Checkpoint.ChainedEvents)))
	}
	return nil
}
