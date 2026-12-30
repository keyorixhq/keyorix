package auditverify

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/notary"
)

// auditHighWaterKey/auditRetentionAnchorKey must byte-for-byte match the
// system_metadata keys internal/core writes under (auditHighWaterKey,
// auditRetentionAnchorKey) — a differential test asserts that.
const (
	auditHighWaterKey       = "audit_checkpoint_highwater"
	auditRetentionAnchorKey = "audit_retention_anchor"
)

// DefaultBatchSize matches internal/storage/store's auditChainVerifyBatch —
// the same shape, not necessarily the same number, but keeping it identical
// means a rows/sec comparison between the online and offline verifiers is
// apples-to-apples.
const DefaultBatchSize = 1000

// Verdict is the top-level result of an offline verification run.
type Verdict string

const (
	// VerdictValid means the chain re-walked cleanly and every check this
	// run was able to perform (given the inputs it was handed) passed. It
	// does NOT mean "no tampering is possible" — see Result.NotProven.
	VerdictValid Verdict = "VALID"
	// VerdictBroken means tamper evidence was found: a modified row, a
	// broken linkage, a certified checkpoint/high-water regression, or an
	// anchor that fails to authenticate.
	VerdictBroken Verdict = "BROKEN"
	// VerdictIndeterminate means the chain re-walks internally consistently
	// from a given point forward, but this run could not authenticate
	// something it needed to in order to rule out tampering — most notably
	// a retention gap with no usable checkpoint key. This is deliberately
	// distinct from both VALID and BROKEN: reporting it as either would be
	// a false alarm or a false assurance (design §5).
	VerdictIndeterminate Verdict = "INDETERMINATE"
	// VerdictSealed means every check passed for the rows that remain, but a
	// loss of audit events was accepted with the checkpoint key (`admin audit
	// accept-loss`, seal.go): the chain is not whole. Never VALID again.
	VerdictSealed Verdict = "SEALED"
	// VerdictRepaired means every check passed and every row verifies, but
	// rows modified after they were written were restored to their certified
	// originals (`admin audit repair-row`, a v 2 seal record of kind "repair"):
	// the chain was tampered with, nothing is missing. Never VALID again. A
	// chain with an accepted loss as well reads SEALED and lists both.
	VerdictRepaired Verdict = "REPAIRED"
	// VerdictRestarted means every check passed, but the chain was restarted
	// (ADR-134, restart.go): the segments before the newest restart record are
	// closed and verify byte for byte against what the records committed to,
	// breaks included, and the current segment walks cleanly from its genesis
	// row. The chain was broken at least once; never VALID again.
	VerdictRestarted Verdict = "RESTARTED"
)

// verdictRank orders verdicts by severity so escalate() only ever moves a
// Result toward the more severe finding, regardless of check order:
// VALID < REPAIRED < SEALED < RESTARTED < INDETERMINATE < BROKEN.
var verdictRank = map[Verdict]int{
	VerdictValid:         0,
	VerdictRepaired:      1,
	VerdictSealed:        2,
	VerdictRestarted:     3,
	VerdictIndeterminate: 4,
	VerdictBroken:        5,
}

// Range bounds the audit_events rows this run actually walked.
type Range struct {
	FromID   uint64    `json:"from_id"`
	ToID     uint64    `json:"to_id"`
	FromTime time.Time `json:"from_time"`
	ToTime   time.Time `json:"to_time"`
}

// CheckpointStatus reports what this run found for the latest
// audit_checkpoints row.
type CheckpointStatus struct {
	Present                bool   `json:"present"`
	Authenticated          bool   `json:"authenticated"` // signature checked and valid under a supplied key
	KeyVersion             string `json:"key_version,omitempty"`
	ChainedEventsCertified int64  `json:"chained_events_certified,omitempty"`
}

// RetentionGapStatus reports whether the chained region's earliest
// surviving row carries a non-genesis prev_hash (i.e. rows before it were
// removed, sanctioned or not).
type RetentionGapStatus struct {
	Present       bool   `json:"present"`
	RowID         uint64 `json:"row_id,omitempty"`
	Authenticated bool   `json:"authenticated"` // an authenticated retention anchor confirmed this gap
	Sanctioned    bool   `json:"sanctioned"`    // Present && Authenticated
}

// AnchorStatus reports the external-notary (RFC 3161) receipt on the latest
// checkpoint, if any.
type AnchorStatus struct {
	Present    bool      `json:"present"`
	Verified   bool      `json:"verified"`
	Provider   string    `json:"provider,omitempty"`
	AnchoredAt time.Time `json:"anchored_at"`
}

// ExternalAnchorStatus reports what this run did with an Options.
// ExternalAnchor bundle, if one was supplied. This is a DISTINCT anchor from
// AnchorStatus above (which only ever reflects the in-DB checkpoint's own
// RFC 3161 receipt) — a bundle supplied via `--anchor` is a copy held
// outside this host's blast radius (design §2/§3), and its authentication
// outcome must never be conflated with the in-DB checkpoint's.
type ExternalAnchorStatus struct {
	Supplied      bool `json:"supplied"`
	Authenticated bool `json:"authenticated"`
	// SHA256 is the digest of the supplied file, compared with the anchor
	// digest each seal records.
	SHA256 string `json:"sha256,omitempty"`
}

// Result is the verdict of one offline verification run. Its JSON shape
// mirrors internal/core/storage.AuditChainVerification's fields (design §7)
// so a compliance pack or dashboard can render either source with one
// renderer.
type Result struct {
	Verdict Verdict `json:"verdict"`
	Reason  string  `json:"reason,omitempty"`
	// ReasonCode is a stable machine-readable code for the reason, set only for
	// the reasons a caller must act on without parsing Reason (ReasonCode*
	// constants); empty otherwise.
	ReasonCode string `json:"reason_code,omitempty"`

	Range         Range `json:"range"`
	ChainedEvents int64 `json:"chained_events"`
	// PurgedEvents is the cumulative count of chained events removed by
	// sanctioned retention purges, taken from the retention anchor only when it
	// authenticated under the supplied key (#3257); 0 otherwise. Checkpoint,
	// high-water and external-anchor counts are compared against
	// ChainedEvents + PurgedEvents.
	PurgedEvents          int64   `json:"purged_events"`
	UnchainedLegacyEvents int64   `json:"unchained_legacy_events"`
	FirstBrokenID         *uint64 `json:"first_broken_id,omitempty"`

	Checkpoint     CheckpointStatus     `json:"checkpoint"`
	RetentionGap   RetentionGapStatus   `json:"retention_gap"`
	Anchor         AnchorStatus         `json:"anchor"`
	ExternalAnchor ExternalAnchorStatus `json:"external_anchor"`
	// OwedBreakGlass reports degraded break-glass activations whose audit rows
	// are owed to the chain (BREAKGLASS-OWED-1); any unsettled one makes the
	// verdict at least INDETERMINATE.
	OwedBreakGlass OwedBreakGlassStatus `json:"owed_break_glass"`
	// KeyTransition reports the checkpoint-key transition records written by
	// rotate-kek / migrate-provider (docs/design-audit-key-transition.md).
	KeyTransition KeyTransitionStatus `json:"key_transition"`
	// Seal reports the accepted audit losses (seal.go).
	Seal SealStatus `json:"seal"`
	// Segments reports the segments of a restarted chain (restart.go), oldest
	// first; empty for a chain never restarted.
	Segments []SegmentReport `json:"segments,omitempty"`

	// AnchorSource records how this run resolved its Options.ExternalAnchor
	// bundle: "flag" (the caller's --anchor was passed explicitly), "config
	// (audit.offline_anchor_path)" (resolved from config because --anchor was
	// not passed), or "none" (no anchor bundle was resolved from either).
	// Set by the caller (server/admin/audit_verify.go's resolveOfflineAnchor)
	// after Verify returns -- this package has no notion of flags or config,
	// only of the bundle it was handed (design §10 Q5 addendum: reviewers of
	// #2084 asked the report to disclose which source served the anchor, not
	// just whether one was authenticated).
	AnchorSource string `json:"anchor_source,omitempty"`
	// AnchorDirNotes says what Options.AnchorDirs held: the directories read,
	// each file not trusted and why, and the anchor picked (anchor_dir_verify.go).
	AnchorDirNotes []string `json:"anchor_dir_notes,omitempty"`

	// NotProven states, in plain language, what this specific run — given
	// the inputs it was handed — does NOT establish. Always non-empty: even
	// a fully-authenticated VALID run cannot rule out a host admin who holds
	// both the database and the checkpoint signing key (design §2). A
	// compliance tool that omits this is overstating what it proves.
	NotProven []string `json:"not_proven"`
	// Deployment is the trail's deployment binding (#5291).
	Deployment DeploymentStatus `json:"deployment"`

	GeneratedAt     time.Time `json:"generated_at"`
	VerifierVersion string    `json:"verifier_version"`

	// keyTransitionEvents are the in-chain system.audit_key_transition rows
	// the walk saw; sealEvents the system.audit_loss_accepted rows.
	keyTransitionEvents []keyTransitionEvent
	sealEvents          []sealEvent
	// stateEventID is the newest in-chain row saying a verification state row
	// exists (its marker, or a discontinuity the server recorded); 0 = none.
	stateEventID uint64
	// discontinuityEventID is the newest in-chain discontinuity event; 0 = none.
	discontinuityEventID uint64
	// restartDoneEventID is the newest in-chain segment restart completion
	// event naming a record digest; 0 = none. Its restart's last step saved a
	// verification state row (#6098).
	restartDoneEventID uint64
	// retentionAnchorRowID is the retention anchor's RowID when the anchor
	// authenticated under the checkpoint key; 0 otherwise.
	retentionAnchorRowID uint64
	// retentionAnchorDeployment is the deployment an authenticated v3
	// retention anchor is bound to.
	retentionAnchorDeployment string
	// deploymentMarkerID is the newest deployment binding marker event and
	// deploymentMarker the id it names ("" when unreadable).
	deploymentMarkerID uint64
	deploymentMarker   string
	// deploymentNotProven are bindDeployment's lines for NotProven.
	deploymentNotProven []string
	// externalAnchorPreBinding: the authenticated external anchor carries no
	// deployment id although the trail is bound; not a signed trace.
	externalAnchorPreBinding bool
	// highWaterAuthenticated / stateAuthenticated: the high-water mark / the
	// verification state row authenticated under the checkpoint key and its
	// signed head is still bound to the chain (a signed trace, checkSignedTrace).
	highWaterAuthenticated bool
	stateAuthenticated     bool
	// checkpointHeadBound: the latest checkpoint authenticated, pins a head
	// (HeadID != 0) and that head passed the head check (#5385). A checkpoint
	// signed on an empty trail certifies no row and is not a signed trace.
	checkpointHeadBound bool
	// activeTransition is the authenticated record for the current key epoch,
	// set by checkKeyTransitions; nil when there is none.
	activeTransition *KeyTransition
	// seals is the binding checkpoints are checked under; sealRecs the
	// authenticated records it was taken from.
	seals    sealBinding
	sealRecs []*Seal
}

// escalate raises r's verdict to v (with reason) only if v outranks the
// current verdict — BROKEN always wins over INDETERMINATE, which always
// wins over VALID, regardless of which check ran first.
func (r *Result) escalate(v Verdict, reason string) {
	r.escalateCode(v, "", reason)
}

// escalateCode is escalate for a reason that carries a ReasonCode*.
func (r *Result) escalateCode(v Verdict, code, reason string) {
	if verdictRank[v] > verdictRank[r.Verdict] {
		r.Verdict = v
		r.Reason = reason
		r.ReasonCode = code
	}
}

// ReasonCodeLegacyHashEncoding marks a chain whose rows are hashed with the
// pre-#1452 encoding: an upgrade step that was not run, not tampering. The fix
// is `keyorix audit migrate-chain-encoding`.
const ReasonCodeLegacyHashEncoding = "legacy_hash_encoding"

// ReasonCodeNoSignedTrace marks a run handed the checkpoint key over a trail
// that holds rows but no signed checkpoint, high-water mark or verification
// state: nothing signed certifies the rows, so a rewrite by a database writer
// who also erased those records cannot be ruled out (checkSignedTrace).
const ReasonCodeNoSignedTrace = "no_signed_trace"

// ExitCode maps this run's verdict to the process exit code
// docs/design-b4-offline-audit-verify.md §6 specifies: 0 VALID, 1 BROKEN
// (tamper detected), 2 INDETERMINATE (could not fully verify — e.g. an
// unauthenticated retention gap, no key to check a real truncation, or a key
// but nothing signed in the database to check the rows against),
// 4 SEALED (verified since an accepted audit loss; the chain is not whole) and
// 5 REPAIRED (every row verifies; modified rows were restored to their
// certified originals) and 7 RESTARTED (the closed segments verify against
// their restart records and the current segment from its genesis row; 6 is
// the CLI's "no verifiable rows" code).
// Never 0 when something was silently unverified — that distinction is the
// single most important behavior of the whole command (design §6). Exit
// code 3 (usage/input error) is NOT represented here: that is a condition
// this package signals by returning a non-nil error from Verify/Open before
// any Result exists, not a verdict on a Result — the caller (the cobra
// command) maps that error case to 3 itself.
func (r *Result) ExitCode() int {
	switch r.Verdict {
	case VerdictValid:
		return 0
	case VerdictBroken:
		return 1
	case VerdictIndeterminate:
		return 2
	case VerdictSealed:
		return 4
	case VerdictRepaired:
		return 5
	case VerdictRestarted:
		return 7
	default:
		return 1
	}
}

// Options configures a Verify run.
type Options struct {
	// CheckpointKey is the KEK-derived audit-checkpoint signing key,
	// extracted by the operator out of band (design Q1). Without it,
	// checkpoint/high-water/retention-anchor rows are read and reported but
	// their signatures are never checked.
	CheckpointKey []byte
	// PreviousCheckpointKeys are checkpoint keys of earlier key epochs (from
	// before a rotate-kek / migrate-provider). Each key transition record's
	// old-key MAC is checked under the one that signs the checkpoint the record
	// names.
	PreviousCheckpointKeys [][]byte
	// TSARoots, if set, lets this run independently re-verify an RFC 3161
	// external-notary anchor on the latest checkpoint — the one check that
	// needs no shared secret at all (design §3).
	TSARoots *x509.CertPool
	// ExternalAnchor, if set, is a signed checkpoint snapshot held outside
	// this host's blast radius (design §3's `--anchor`) — cross-checked
	// against the live chain once authenticated by CheckpointKey and/or
	// TSARoots. See crossCheckExternalAnchor.
	ExternalAnchor *ExternalAnchorBundle
	// ExternalAnchorSHA256 is the hex SHA-256 of the --anchor file's bytes,
	// compared with the anchor digest each seal records (checkSealAnchor).
	ExternalAnchorSHA256 string
	// AnchorDirs are `--anchor-dir` directories (ReadAnchorDir): the newest
	// anchor in them that authenticates under CheckpointKey and the trail's
	// current seal list becomes ExternalAnchor; none is INDETERMINATE at best.
	// Ignored when ExternalAnchor is set (the caller refuses both).
	AnchorDirs []*AnchorDir
	// WitnessPath is the host's high-water witness file of the database
	// verified (SQLite only; WitnessPath()), or "" for none: checkWitness
	// compares the database with the mark the file certifies.
	WitnessPath string
	// DeploymentID, if set, pins the deployment the trail must be bound to
	// (#5291); otherwise the audit_deployment_id row of the database under
	// test is expected ("unpinned").
	DeploymentID string
	// BatchSize overrides DefaultBatchSize for the keyset-paginated walk.
	BatchSize int
	// Now overrides time.Now for Result.GeneratedAt (tests only).
	Now func() time.Time
}

// Verify re-walks db's audit hash chain and reports whether it is intact,
// per the trust model in docs/design-b4-offline-audit-verify.md.
func Verify(ctx context.Context, db *DB, opts Options) (*Result, error) {
	if err := checkCheckpointKeyLens(opts); err != nil {
		return nil, err
	}
	if opts.DeploymentID != "" && !ValidDeploymentID(opts.DeploymentID) {
		return nil, fmt.Errorf("deployment id: want 1 to %d characters of [A-Za-z0-9._-]", deploymentIDMaxLen)
	}
	batchSize := opts.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	result := &Result{Verdict: VerdictValid, GeneratedAt: now().UTC(), VerifierVersion: Version}

	fromID, toID, fromTime, toTime, empty, err := db.EventRange(ctx)
	if err != nil {
		return nil, err
	}
	if !empty {
		result.Range = Range{FromID: fromID, ToID: toID, FromTime: fromTime, ToTime: toTime}
	}

	// Best-effort load + authenticate the retention anchor before the walk,
	// so the first-batch check below can seed from it when it both exists
	// and verifies under the supplied key.
	var anchor *RetentionAnchor
	var purgedBreak *PurgedBreak
	anchorAuthenticated := false
	if rawVal, found, err := db.GetSystemMetadata(ctx, auditRetentionAnchorKey); err != nil {
		return nil, err
	} else if found {
		if a, ok := ParseRetentionAnchorValue(rawVal); ok {
			if len(opts.CheckpointKey) > 0 && a.SigMatches(opts.CheckpointKey) {
				anchor = &RetentionAnchor{RowID: a.RowID, PrevHash: a.PrevHash, EntryHash: a.EntryHash, PurgedEvents: a.PurgedEvents}
				anchorAuthenticated = true
				result.retentionAnchorRowID = a.RowID
				result.retentionAnchorDeployment = a.DeploymentID
				purgedBreak = a.PurgedBreak
				// Only an authenticated count is ever credited (#3257).
				result.PurgedEvents = a.PurgedEvents
			}
		}
	}

	seals, err := loadSeals(ctx, db, opts)
	if err != nil {
		return nil, err
	}
	useAnchorDirs(&opts, seals, result)
	var gaps []sealedGap
	if seals.authenticated {
		gaps = sealedGaps(seals.recs)
		result.seals, result.sealRecs = sealBindingOf(seals.recs), seals.recs
	}
	if len(seals.recs) > 0 || seals.problem != "" {
		result.Seal = SealStatus{Present: true, Records: len(seals.recs)}
	}

	// A restarted chain: the closed segments and genesis rows first (restart.go),
	// then the walk of the current segment from its genesis row.
	var start *segmentStart
	if seals.authenticated {
		if start, err = checkSegments(ctx, db, result, seals.recs, anchor, gaps); err != nil {
			return nil, err
		}
	}
	if result.Verdict != VerdictBroken {
		if err := walkChain(ctx, db, batchSize, result, anchor, anchorAuthenticated, gaps, start); err != nil {
			return nil, err
		}
	}
	// A restart anchor (no entry_hash: a purge removed every row before RowID,
	// and the chain started again at genesis, #4351) is bound to this chain by
	// its RowID: no row below it may exist.
	if anchor != nil && anchor.EntryHash == "" && !empty && fromID < anchor.RowID && result.Verdict != VerdictBroken {
		id := fromID
		result.FirstBrokenID = &id
		result.escalate(VerdictBroken, fmt.Sprintf("audit event #%d is below #%d, the first id the signed retention anchor says survived a purge "+
			"that removed every earlier row (rows put back, or the anchor belongs to another chain)", fromID, anchor.RowID))
	}
	// #5926: a purge removed rows of a broken chain; the walk can no longer
	// see them, the authenticated anchor says so.
	if purgedBreakInForce(purgedBreak, seals) && result.Verdict != VerdictBroken {
		id := purgedBreak.FirstBrokenID
		result.FirstBrokenID = &id
		result.escalate(VerdictBroken, PurgedBreakReason(anchor.RowID, *purgedBreak))
	}
	if seals.problem != "" {
		// Not stepped over: the walk broke at the gap (and the checkpoints
		// written since are bound to the seal), so this explains it.
		why := "the audit seal record cannot be trusted: " + seals.problem
		switch {
		case result.Verdict == VerdictBroken && seals.staleKey:
			// The stale key explains the break at the sealed gap, so it
			// leads; the verdict is unchanged (#4922).
			result.Reason = why + " (" + result.Reason + ")"
		case result.Verdict == VerdictBroken:
			result.Reason += " (" + why + ")"
		}
		result.escalate(VerdictBroken, why)
	} else if seals.authenticated && result.Verdict != VerdictBroken {
		checkSealEvents(result, seals)
		if result.Verdict != VerdictBroken {
			if err := checkRepairedRows(ctx, db, result, seals.recs); err != nil {
				return nil, err
			}
		}
	}

	if err := bindDeployment(ctx, db, opts, result); err != nil {
		return nil, err
	}
	if start != nil && result.Verdict != VerdictBroken {
		checkRestartDeployment(result, seals.recs)
	}

	// A genuine content/linkage break (or an authenticated-but-mismatched
	// retention anchor) already fully explains the verdict; enforcing
	// checkpoint/high-water on top adds nothing but noise.
	if result.Verdict != VerdictBroken {
		if err := enforceCheckpoint(ctx, db, opts, result); err != nil {
			return nil, err
		}
		if err := checkKeyTransitions(ctx, db, opts, result); err != nil {
			return nil, err
		}
		if err := checkVerifyState(ctx, db, opts, result); err != nil {
			return nil, err
		}
		if err := checkWitness(ctx, db, opts, result); err != nil {
			return nil, err
		}
	} else {
		// Still surface checkpoint presence informationally even when the
		// walk itself already failed — an operator comparing this report
		// against the compliance page shouldn't see checkpoint fields
		// silently blank for no stated reason.
		if cp, err := db.LatestCheckpoint(ctx); err == nil && cp != nil {
			result.Checkpoint.Present = true
			result.Checkpoint.KeyVersion = cp.KeyVersion
			result.Checkpoint.ChainedEventsCertified = cp.ChainedEvents
		}
	}

	if opts.ExternalAnchor != nil && result.Verdict != VerdictBroken {
		if err := crossCheckExternalAnchor(ctx, db, opts, result); err != nil {
			return nil, err
		}
	}

	checkSignedTrace(opts, result, empty)

	checkOwedBreakGlass(ctx, db, result)

	if seals.authenticated && len(seals.recs) > 0 {
		result.Seal.Authenticated = result.Verdict != VerdictBroken
		result.Seal.Seals = summarizeSeals(seals.recs, opts, result)
		var losses, repairs, restarts int
		for _, r := range seals.recs {
			switch r.kind() {
			case SealKindRepair:
				repairs++
			case SealKindRestart:
				restarts++
			default:
				losses++
			}
		}
		switch {
		case restarts > 0:
			reportCurrentSegment(result, start)
			result.escalate(VerdictRestarted, restartedReason(result, restarts, losses, repairs))
		case losses > 0 && repairs > 0:
			result.escalate(VerdictSealed, fmt.Sprintf("the audit chain is sealed: %d loss(es) of audit events were accepted with the checkpoint key "+
				"(admin audit accept-loss) and %d repair(s) restored modified rows to their certified originals; "+
				"the rows that remain verify, the chain is not whole", losses, repairs))
		case losses > 0:
			result.escalate(VerdictSealed, fmt.Sprintf("the audit chain is sealed: %d loss(es) of audit events were accepted with the checkpoint key "+
				"(admin audit accept-loss); the rows that remain verify, the chain is not whole", losses))
		default:
			result.escalate(VerdictRepaired, fmt.Sprintf("the audit chain is repaired: %d repair(s) restored audit events modified after they were "+
				"written to their certified originals with the checkpoint key; every row verifies, the chain was "+
				"tampered with and is never reported valid again", repairs))
		}
	}

	result.NotProven = buildNotProven(opts, result)
	return result, nil
}

// walkChain re-derives every chained row's entry_hash in ascending id order,
// in bounded batches, mirroring internal/storage/store.VerifyAuditChain's
// walk exactly except for the retention-gap seeding, which additionally
// distinguishes an authenticated sanction from an unauthenticated one
// (design §5 — the online code has no INDETERMINATE concept to report).
//
// gaps are the authenticated sealed gaps (seal.go), stepped over only at the
// exact rows each names: the row before the gap must be the recorded last
// surviving one (with its hash), and the first row after it must carry the
// recorded hash, which covers its prev_hash.
//
// start, when set, is the current segment of a restarted chain (restart.go):
// the walk covers only the rows after the newest closed segment, from its
// genesis row (checkSegments checked it against its record), and the closed
// segments' certified rows count towards ChainedEvents.
func walkChain(ctx context.Context, db *DB, batchSize int, result *Result, anchor *RetentionAnchor, anchorAuthenticated bool, gaps []sealedGap, start *segmentStart) error {
	prevHash := GenesisHash
	var versions hashVersionWalk
	started := false
	firstBatch := true
	var lastID, lastChained uint64
	var chainedEvents, unchained int64
	var closedRows int64
	if start != nil {
		lastID, prevHash, closedRows = start.afterID, start.prevHash, start.closedRows
		var current []sealedGap
		for _, g := range gaps {
			if g.ResumeID > start.afterID {
				current = append(current, g)
			}
		}
		gaps = current
		defer func() { result.ChainedEvents += start.closedChained }()
	}
	broken := func(id uint64, reason string) {
		result.FirstBrokenID = &id
		result.escalate(VerdictBroken, reason)
		result.ChainedEvents, result.UnchainedLegacyEvents = chainedEvents, unchained
	}

	for {
		batch, err := db.StreamAuditEvents(ctx, lastID, batchSize)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			break
		}

		if firstBatch {
			firstBatch = false
			head := batch[0]
			if start != nil && start.genesisID != 0 && head.ID == start.genesisID {
				// The genesis row starts the current segment; a purge that
				// stopped at it removed whole closed segments only.
				if anchor != nil && anchorAuthenticated && anchor.RowID == head.ID && head.PrevHash == anchor.PrevHash && head.EntryHash == anchor.EntryHash {
					result.RetentionGap = RetentionGapStatus{Present: true, RowID: head.ID, Authenticated: true, Sanctioned: true}
				}
			} else if head.EntryHash != "" && head.PrevHash != GenesisHash {
				result.RetentionGap.Present = true
				result.RetentionGap.RowID = head.ID

				switch {
				case anchor != nil && anchorAuthenticated &&
					head.ID == anchor.RowID && head.PrevHash == anchor.PrevHash && head.EntryHash == anchor.EntryHash:
					result.RetentionGap.Authenticated = true
					result.RetentionGap.Sanctioned = true
					prevHash = anchor.PrevHash
					started = true

				case anchor != nil && anchorAuthenticated:
					// An authenticated anchor exists but does not match the
					// live earliest row: rows were removed outside a
					// sanctioned purge, or the anchor is stale. Real tamper
					// evidence, not ambiguity — mirrors
					// VerifyAuditChain's exact check.
					id := head.ID
					result.FirstBrokenID = &id
					result.escalate(VerdictBroken, fmt.Sprintf(
						"earliest surviving audit event #%d does not match the authenticated retention re-anchor "+
							"(rows removed outside a sanctioned purge, or the re-anchor is stale)", head.ID))
					result.ChainedEvents, result.UnchainedLegacyEvents = chainedEvents, unchained
					return nil

				case anchor == nil && sealedGapAt(gaps, head.ID) != nil:
					// The first surviving row resumes an accepted gap at the
					// chain start: not a retention gap; the gap check below links it.
					result.RetentionGap = RetentionGapStatus{}

				default:
					// No usable anchor: seed from the row's own claimed
					// prev_hash so the REST of the chain can still be
					// checked for internal consistency, but do not claim
					// this gap is sanctioned.
					result.RetentionGap.Authenticated = false
					result.escalate(VerdictIndeterminate, fmt.Sprintf(
						"retention gap present before event #%d, unauthenticated: no checkpoint signing key was "+
							"supplied (or the retention anchor does not verify), so this cannot be distinguished "+
							"from a broken chain — the surviving chain from here forward re-walks internally "+
							"consistently", head.ID))
					prevHash = head.PrevHash
					started = true
				}
			}
		}

		for _, e := range batch {
			if start != nil && e.ID == start.genesisID {
				prevHash, lastChained, started, versions.versioned = e.EntryHash, e.ID, true, true
				chainedEvents++
				continue
			}
			// Gaps a sanctioned purge removed, or whose resume row is gone.
			for len(gaps) > 0 && gaps[0].ResumeID < e.ID {
				if chainedEvents == 0 {
					gaps = gaps[1:] // purged with the rows before this one
					continue
				}
				g := gaps[0]
				broken(g.ResumeID, fmt.Sprintf("audit event #%d, the first surviving row after sealed gap #%d, is missing", g.ResumeID, g.seq))
				return nil
			}
			if len(gaps) > 0 && gaps[0].ResumeID == e.ID && e.EntryHash != "" {
				g := gaps[0]
				gaps = gaps[1:]
				if chainedEvents == 0 && result.RetentionGap.Sanctioned {
					// A sanctioned purge left the resume row first: the
					// retention anchor already authenticated its prev_hash.
					g.LastGoodID, g.LastGoodHash = lastChained, prevHash
				}
				if lastChained != g.LastGoodID || (g.LastGoodID != 0 && prevHash != g.LastGoodHash) || e.EntryHash != g.ResumeHash {
					broken(e.ID, fmt.Sprintf("the rows around sealed gap #%d (after #%d, resuming at #%d) are not the ones the seal recorded: rows were removed, rewritten or put back around an accepted loss",
						g.seq, g.LastGoodID, g.ResumeID))
					return nil
				}
				// Accept the link the seal names; the recompute below still
				// checks the row's own contents and prev_hash.
				prevHash, started = e.PrevHash, true
			}
			if !started {
				if e.EntryHash == "" {
					if e.HashVersion != nil {
						broken(e.ID, fmt.Sprintf("event #%d carries hash_version %d but no entry_hash: the server sets a version only on a row it hashes", e.ID, *e.HashVersion))
						return nil
					}
					unchained++
					continue
				}
				started = true
			}
			if e.EntryHash == "" {
				id := e.ID
				result.FirstBrokenID = &id
				result.escalate(VerdictBroken, fmt.Sprintf(
					"event #%d has no entry_hash (chain data removed after a chained region began)", e.ID))
				result.ChainedEvents, result.UnchainedLegacyEvents = chainedEvents, unchained
				return nil
			}
			if e.nullColumn != "" {
				broken(e.ID, fmt.Sprintf(
					"event #%d holds NULL in %s, a column the server never writes NULL into a chained row "+
						"(written directly into the database)", e.ID, e.nullColumn))
				return nil
			}
			if reason := versions.check(e); reason != "" {
				broken(e.ID, reason)
				return nil
			}
			if e.PrevHash != prevHash {
				id := e.ID
				result.FirstBrokenID = &id
				result.escalate(VerdictBroken, fmt.Sprintf(
					"event #%d's prev_hash does not link to the preceding event (row inserted, deleted, or reordered)", e.ID))
				result.ChainedEvents, result.UnchainedLegacyEvents = chainedEvents, unchained
				return nil
			}
			if ComputeEntryHash(e, e.PrevHash) != e.EntryHash {
				id := e.ID
				result.FirstBrokenID = &id
				if e.HashVersion == nil && ComputeEntryHashPre1452(e, e.PrevHash) == e.EntryHash {
					result.escalateCode(VerdictBroken, ReasonCodeLegacyHashEncoding, fmt.Sprintf(
						"event #%d was hashed with the old audit-hash format (used before 2026-08-16) and has not been "+
							"converted to the current one. This is an upgrade step that was not run, not evidence of "+
							"tampering. To fix it, run `keyorix audit migrate-chain-encoding` to preview, then add "+
							"--confirm, in a maintenance window with no other writers", e.ID))
				} else {
					result.escalate(VerdictBroken, fmt.Sprintf(
						"event #%d's recorded entry_hash does not match the row's contents — "+
							"the row was changed after it was written", e.ID))
				}
				result.ChainedEvents, result.UnchainedLegacyEvents = chainedEvents, unchained
				return nil
			}
			prevHash, lastChained = e.EntryHash, e.ID
			chainedEvents++
			collectChainEvent(result, e)
		}

		lastID = batch[len(batch)-1].ID
		if len(batch) < batchSize {
			break
		}
	}
	if len(gaps) > 0 {
		g := gaps[0]
		broken(g.ResumeID, fmt.Sprintf("audit event #%d, the first surviving row after sealed gap #%d, is missing", g.ResumeID, g.seq))
		return nil
	}

	result.ChainedEvents, result.UnchainedLegacyEvents = chainedEvents, unchained
	// The keyset walk (id > last id) never visits a row with id 0 or a NULL id,
	// nor a second row under an id a batch already ended on (a schema edited to
	// drop the primary key): every row up to the last one walked must have been
	// walked, or such rows sit in the table unverified.
	held, err := db.CountAuditEventsThrough(ctx, lastID)
	if err != nil {
		return err
	}
	if walked := chainedEvents + unchained + closedRows; held != walked {
		result.escalate(VerdictBroken, fmt.Sprintf(
			"audit_events holds %d row(s) with an id up to #%d (or a NULL id), but the id-ordered walk visited %d: "+
				"rows with id 0, a NULL id or a duplicated id are outside the chain (inserted directly, or through an altered schema)",
			held, lastID, walked))
	}
	return nil
}

// collectChainEvent records e when it is one of the chain's in-chain events
// a later check reads. Called for every row that verified.
func collectChainEvent(result *Result, e *AuditEventRow) {
	switch e.EventType {
	case auditKeyTransitionEvent:
		result.keyTransitionEvents = append(result.keyTransitionEvents, keyTransitionEvent{id: e.ID, description: e.Description})
	case auditSealEvent, auditRepairEvent:
		se := sealEvent{id: e.ID, repair: e.EventType == auditRepairEvent}
		if m := sealEventDigestRE.FindStringSubmatch(e.Description); m != nil {
			se.digest = m[1]
		}
		result.sealEvents = append(result.sealEvents, se)
	case deploymentBoundEvent:
		result.deploymentMarkerID = e.ID
		result.deploymentMarker, _ = deploymentFromMarker(e.Description)
	case auditVerifyStateMarkerEvent:
		result.stateEventID = e.ID
	case auditVerifyStateDiscontinuityEvent:
		result.stateEventID, result.discontinuityEventID = e.ID, e.ID
	case auditRestartCompletedEvent:
		if sealEventDigestRE.MatchString(e.Description) {
			result.restartDoneEventID = e.ID
		}
	}
}

// sealedGapAt returns the gap resuming at id, if any.
func sealedGapAt(gaps []sealedGap, id uint64) *sealedGap {
	for i := range gaps {
		if gaps[i].ResumeID == id {
			return &gaps[i]
		}
	}
	return nil
}

// enforceCheckpoint augments a clean walk with checkpoint/high-water/anchor
// checks. Unlike internal/core's online enforcement (which reconciles a
// stale-vs-tampered checkpoint by comparing key VERSIONS), this offline tool
// is handed a single raw key by the operator (design Q1) with no separate
// version-rotation concept to reconcile against — so a signature that fails
// to verify under the supplied key is reported as tamper evidence directly,
// not excused as a possible rotation. That is a deliberate simplification
// for a read-only, single-shot tool, not an oversight; see this function's
// call sites in verify_test.go for the exact behavior this produces on a
// forged checkpoint. The verdict for a high-water mark that fails under a key
// a key transition record proves superseded is still BROKEN; only its reason
// names the two key versions instead of suggesting tampering (#4922).
func enforceCheckpoint(ctx context.Context, db *DB, opts Options, result *Result) error {
	cp, err := db.LatestCheckpoint(ctx)
	if err != nil {
		return err
	}
	if cp != nil {
		result.Checkpoint.Present = true
		result.Checkpoint.KeyVersion = cp.KeyVersion
		result.Checkpoint.ChainedEventsCertified = cp.ChainedEvents
		if len(cp.AnchorToken) > 0 {
			result.Anchor.Present = true
			result.Anchor.Provider = notary.RedactProvider(cp.AnchorProvider)
			if cp.AnchoredAt != nil {
				result.Anchor.AnchoredAt = *cp.AnchoredAt
			}
		}
	}

	if len(opts.CheckpointKey) == 0 {
		return nil // nothing further can be authenticated without a key
	}

	// High-water anti-rollback check (mirrors internal/core's
	// enforceAuditHighWater, strict path — this offline tool only ever runs
	// the read path, never the write/recovery path).
	var floor int64
	hwVal, hwFound, err := db.GetSystemMetadata(ctx, auditHighWaterKey)
	if err != nil {
		return err
	}
	markAuthenticated := false
	var markCP *Checkpoint
	if hwFound {
		if hwCP, hwSig, parsed := ParseHighWater(hwVal); parsed {
			if hwCP.DeploymentID != result.seals.DeploymentID {
				result.escalate(VerdictBroken, deploymentMismatch("the audit high-water mark", hwCP.DeploymentID, result))
			} else if hwCP.Seals != result.seals.N || hwCP.SealDigest != result.seals.Digest {
				result.escalate(VerdictBroken, fmt.Sprintf(
					"audit high-water mark was written under %d accepted audit loss(es), but the authenticated seal record holds %d "+
						"(the mark or the seal record was replaced)", hwCP.Seals, result.seals.N))
			} else if HighWaterSigMatches(hwCP, hwSig, opts.CheckpointKey) {
				markAuthenticated = true
				markCP = hwCP
				floor = hwCP.ChainedEvents
			} else {
				reason := fmt.Sprintf("audit high-water mark fails its signature under the supplied checkpoint key (claims key "+
					"version %q) — the high-water row was tampered with, or the wrong key was supplied", hwCP.KeyVersion)
				stale, err := supersededKeyVersion(ctx, db, opts.CheckpointKey)
				if err != nil {
					return err
				}
				if stale != "" && stale != hwCP.KeyVersion {
					// Still BROKEN: only the reason changes, for a key a later key
					// transition is proven to have replaced (#4922).
					reason = fmt.Sprintf("audit high-water mark fails its signature under the supplied checkpoint key: "+
						"supplied checkpoint key is version %q, the instance signed with %q: re-export the key after "+
						"every rotate-kek, or pass the earlier one with --previous-checkpoint-key-file", stale, hwCP.KeyVersion)
				}
				result.escalate(VerdictBroken, reason)
			}
		}
		// A malformed mark is treated as absent, matching internal/core.
	}
	if markAuthenticated {
		// The mark is a floor either way; it is a signed trace only when the
		// head it signs is still bound to the chain (REVFIX-5381-1 F1). A kept
		// mark whose head was rewritten and re-chained proves a count, not rows.
		bound, err := highWaterHeadBound(ctx, db, markCP, result)
		if err != nil {
			return err
		}
		result.highWaterAuthenticated = bound
	}
	if !markAuthenticated && result.Verdict != VerdictBroken && cp != nil {
		result.escalate(VerdictBroken,
			"audit high-water mark is missing or malformed although a signed checkpoint exists — "+
				"the anti-rollback mark was deleted or tampered with")
	}
	if result.Verdict != VerdictBroken && result.ChainedEvents+result.PurgedEvents < floor {
		result.escalate(VerdictBroken, fmt.Sprintf(
			"audit trail truncated below the certified high-water mark: %d events were previously certified, only %s",
			floor, describeCount(result.ChainedEvents, result.PurgedEvents, "remain")))
	}

	if cp == nil || result.Verdict == VerdictBroken {
		return nil
	}

	if !CheckpointSignatureValid(cp.bound(result.seals), opts.CheckpointKey) {
		if pre := result.seals; pre.DeploymentID != "" {
			if pre.DeploymentID = ""; CheckpointSignatureValid(cp.bound(pre), opts.CheckpointKey) {
				result.escalate(VerdictBroken, deploymentMismatch(fmt.Sprintf("audit checkpoint #%d", cp.ID), "", result))
				return nil
			}
		}
		result.escalate(VerdictBroken, fmt.Sprintf(
			"audit checkpoint #%d does not verify under the supplied checkpoint key — it fails its signature "+
				"(tampered, or the wrong key was supplied)", cp.ID))
		return nil
	}
	result.Checkpoint.Authenticated = true

	if result.ChainedEvents+result.PurgedEvents < cp.ChainedEvents {
		result.escalate(VerdictBroken, fmt.Sprintf(
			"audit trail truncated below signed checkpoint #%d: it certified %d chained events, only %s",
			cp.ID, cp.ChainedEvents, describeCount(result.ChainedEvents, result.PurgedEvents, "remain")))
		return nil
	}
	if cp.HeadID != 0 {
		hash, found, err := db.AuditEntryHashByID(ctx, cp.HeadID)
		if err != nil {
			return err
		}
		// A head below the authenticated retention anchor's RowID (the first id
		// no sanctioned purge removed) was purged, not truncated (#4351); one at
		// or above it must still be there.
		purgedHead := result.retentionAnchorRowID != 0 && cp.HeadID < result.retentionAnchorRowID
		if !found && !purgedHead {
			result.escalate(VerdictBroken, fmt.Sprintf(
				"audit event #%d certified by checkpoint #%d is missing (tail-truncation or genesis re-seed)",
				cp.HeadID, cp.ID))
			return nil
		}
		if found && hash != cp.HeadHash {
			result.escalate(VerdictBroken, fmt.Sprintf(
				"audit event #%d hash differs from signed checkpoint #%d (certified head was rewritten)",
				cp.HeadID, cp.ID))
			return nil
		}
		// The head is there with the signed hash, or was purged below the
		// authenticated retention anchor (the highWaterHeadBound rule).
		result.checkpointHeadBound = true
	}

	if result.Anchor.Present && opts.TSARoots != nil {
		localCP := (&Checkpoint{ChainedEvents: cp.ChainedEvents, HeadID: cp.HeadID, HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion}).bound(result.seals)
		if _, err := notary.VerifyReceipt(opts.TSARoots, []byte(checkpointCanonical(localCP)), cp.AnchorToken); err != nil {
			result.escalate(VerdictBroken, fmt.Sprintf(
				"audit checkpoint #%d external anchor failed verification against the configured trust root: %v",
				cp.ID, err))
			return nil
		}
		result.Anchor.Verified = true
	}

	return nil
}

// highWaterHeadBound reports whether the authenticated high-water mark's signed
// head is still in the chain with the hash it signs, or lies below the
// authenticated retention anchor (purged, not truncated: the exception the
// checkpoint head check makes). A mark with no head (HeadID 0), or whose head
// row is missing or rewritten, is only a count: a database writer who rewrites
// a row, keeps the mark and regrows the count past its floor re-walks cleanly.
// Not bound is not BROKEN here (core parity, see differential_test.go); it only
// means the mark is not a signed trace for checkSignedTrace.
func highWaterHeadBound(ctx context.Context, db *DB, mark *Checkpoint, result *Result) (bool, error) {
	if mark.HeadID == 0 {
		return false, nil
	}
	hash, found, err := db.AuditEntryHashByID(ctx, mark.HeadID)
	if err != nil {
		return false, err
	}
	if found {
		return hash == mark.HeadHash, nil
	}
	return result.retentionAnchorRowID != 0 && mark.HeadID < result.retentionAnchorRowID, nil
}

// signedTraceAuthenticated reports whether this run authenticated anything
// signed that certifies earlier rows: the latest checkpoint, the high-water
// mark or the verification state row whose signed head still matches the
// chain, or an external anchor. Checkpoint.Authenticated alone (signature
// valid) is not enough: a checkpoint signed on an empty trail pins no head,
// and a kept copy of it survives a rewrite and re-chain (#5385).
func signedTraceAuthenticated(result *Result) bool {
	return result.checkpointHeadBound || result.highWaterAuthenticated || result.stateAuthenticated ||
		(result.ExternalAnchor.Authenticated && !result.externalAnchorPreBinding)
}

// checkSignedTrace makes a run with the checkpoint key INDETERMINATE when the
// trail holds rows but nothing signed authenticates (SEC-1). Every signed
// record of earlier certification lives in the database under test: the
// checkpoint rows, the high-water mark, the verification state row and its
// in-chain marker. A database writer without the key who deletes all four and
// recomputes the unkeyed chain from genesis leaves a trail that re-walks
// cleanly, so VALID would claim more than this run proved.
//
// A young install is told apart the way the server tells a deleted state row
// from an honest first start: by the marker. Once the server has started with
// checkpoints on, its first tick (run at once when no checkpoint exists, see
// internal/core AuditCheckpointFirstTickDelay) writes a signed checkpoint, the
// high-water mark and the state row with its marker; a marker without the row
// is already BROKEN (checkVerifyState). So a trail with rows and none of them
// is either one no such server has certified yet, or one whose signed records
// were erased, and only an anchor held off this host can tell which. An empty
// trail stays VALID: there is nothing to certify.
func checkSignedTrace(opts Options, result *Result, empty bool) {
	if len(opts.CheckpointKey) == 0 || empty || signedTraceAuthenticated(result) {
		return
	}
	result.escalateCode(VerdictIndeterminate, ReasonCodeNoSignedTrace, fmt.Sprintf(
		"the checkpoint key was supplied, but nothing signed in this database authenticates the %d audit event(s) it holds: "+
			"no signed checkpoint, no audit high-water mark and no signed verification state (nor the in-chain marker that one "+
			"exists). A database writer who erased those records and recomputed the chain leaves exactly this, so it cannot be "+
			"told from an install whose server never wrote a checkpoint. To settle it, verify against an anchor exported "+
			"earlier and held off this host: --anchor-dir <publication directory> or --anchor <exported checkpoint file>",
		result.ChainedEvents+result.UnchainedLegacyEvents))
}

// describeCount mirrors internal/core.describeAuditCount: with purged == 0 the
// text is exactly the pre-#3257 "<n> <suffix>".
func describeCount(chained, purged int64, suffix string) string {
	if purged == 0 {
		return fmt.Sprintf("%d %s", chained, suffix)
	}
	return fmt.Sprintf("%d %s plus %d removed by signed retention purges", chained, suffix, purged)
}

// buildNotProven states, in plain language and derived purely from what
// opts actually supplied, what this specific run does not establish. Always
// includes the host-admin caveat (design §2) regardless of inputs — no
// combination of flags to this offline tool can close that gap; only an
// anchor genuinely held outside the host's blast radius can, and even then
// only from the moment the anchor was taken.
func buildNotProven(opts Options, result *Result) []string {
	hostAdmin := "a host admin holding both this database and its checkpoint signing key can fabricate a fully " +
		"self-consistent, validly-checkpointed history"
	if signedTraceAuthenticated(result) {
		// Only a signed record this run authenticated pins what a DB-only actor
		// could not rewrite; without one the claim would be false (SEC-1).
		hostAdmin += "; this verification proves only that a DB-only actor (without that key) could not have " +
			"tampered undetectably"
	}
	notProven := append([]string{hostAdmin}, result.deploymentNotProven...)
	if len(opts.CheckpointKey) == 0 {
		notProven = append(notProven,
			"no checkpoint signing key was supplied: tail-truncation and genesis re-seed are not detected by a "+
				"bare linkage re-walk alone (a shorter, self-consistent chain still verifies) — only the linkage "+
				"of rows still present in the table was checked")
	}
	if result.RetentionGap.Present && !result.RetentionGap.Authenticated {
		notProven = append(notProven, fmt.Sprintf(
			"a retention gap before event #%d could not be authenticated as a sanctioned purge; anything before "+
				"it is neither confirmed sanctioned nor confirmed tampered", result.RetentionGap.RowID))
	}
	if result.Anchor.Present && !result.Anchor.Verified {
		reason := "no --tsa-roots trust anchor was supplied"
		if opts.TSARoots != nil {
			reason = "the external-notary anchor did not verify against the supplied trust root"
		}
		notProven = append(notProven, fmt.Sprintf(
			"a checkpoint anchor token is present but was not independently re-verified against a TSA trust root (%s)", reason))
	}
	if !result.OwedBreakGlass.Checked {
		notProven = append(notProven, fmt.Sprintf(
			"whether any break-glass activation granted during an audit outage still owes audit rows to the chain "+
				"(break_glass_activations could not be read: %s)", result.OwedBreakGlass.Error))
	} else {
		notProven = append(notProven,
			"that each SETTLED degraded break-glass activation's owed rows are in the chain: the server marks it settled "+
				"in the same transaction as the append of its last owed row, and this run does not re-derive that from audit_events")
	}
	if kt := result.KeyTransition; kt.Present && kt.OldKeyVerified < kt.Records {
		notProven = append(notProven, fmt.Sprintf(
			"the old-key signature of %d of %d key transition record(s) was not checked: pass the earlier checkpoint key(s) "+
				"with --previous-checkpoint-key-file to prove the pre-rotation state was not forged by a holder of the new key",
			kt.Records-kt.OldKeyVerified, kt.Records))
	}
	if st := result.Seal; st.Present && st.Authenticated {
		for _, sl := range st.Seals {
			if sl.Kind == SealKindRepair {
				for _, row := range sl.Rows {
					notProven = append(notProven, fmt.Sprintf(
						"who modified audit event #%d, or when: seal #%d restored its certified original (%s, by %s, approved by %s: %s); "+
							"the modified bytes are kept in the record (sha256 %s)", row.ID, sl.Seq, sl.At.UTC().Format(time.RFC3339),
						sl.Operator, sl.Approver, sl.Reason, row.ModifiedDigest))
				}
				continue
			}
			lost := "an unmeasured number of"
			if sl.LostEvents >= 0 {
				lost = fmt.Sprintf("%d", sl.LostEvents)
			}
			notProven = append(notProven, fmt.Sprintf(
				"anything about the %s audit event(s) seal #%d accepted as lost (%s, by %s: %s): they are gone, and this run "+
					"proves only the rows that remain", lost, sl.Seq, sl.At.UTC().Format(time.RFC3339), sl.Operator, sl.Reason))
			for _, u := range sl.Unpinned {
				notProven = append(notProven, fmt.Sprintf(
					"that audit events #%d through #%d were not rewritten before seal #%d was accepted: no signed artifact "+
						"pinned them then (the seal records them as unpinned); compare them with a backup or an off-host anchor",
					u.FromID, u.ThroughID, sl.Seq))
			}
			if a := sl.Anchor; a != nil && !a.VerifiedAtAcceptance && a.Check != SealAnchorMatches {
				notProven = append(notProven, fmt.Sprintf(
					"that the anchor seal #%d recorded by digest only (sha256 %s) certified the lost rows: it was not checked "+
						"at acceptance, and this run did not confirm it (%s)", sl.Seq, a.Digest, a.Check))
			}
		}
	}
	if result.ExternalAnchor.Supplied && !result.ExternalAnchor.Authenticated {
		notProven = append(notProven,
			"an --anchor bundle was supplied but could not be authenticated by either the checkpoint key (current or a "+
				"supplied previous one) or an RFC 3161 trust root; its claims were not cross-checked against this database "+
				"and are advisory only")
	}
	if len(opts.CheckpointKey) > 0 && !result.Checkpoint.Authenticated && !result.ExternalAnchor.Authenticated {
		notProven = append(notProven,
			"no signed checkpoint was found to authenticate: a tail truncation that also deleted every checkpoint row, the "+
				"high-water mark and the verification state looks exactly like a deployment that never wrote a checkpoint; "+
				"pass an --anchor exported earlier to rule it out")
	}
	return notProven
}
