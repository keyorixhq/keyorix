package auditverify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The planner of `admin audit restart-chain` (ADR-134 §4.3, AUDIT-RESTART-CMD-1):
// the commitment a segment restart record makes to the segment it closes, taken
// from a fresh walk of this verifier. It covers a break in the current segment
// (S1). A reclose of a changed closed segment (F9), a break that is not at a row
// (a verification-state discontinuity on an intact chain), the pinned-original
// check (F7) and the accept-loss and repair-row planners over the same walk are
// refused here, each with its reason.

// ErrRestartRefused marks a segment restart the planner will not plan.
var ErrRestartRefused = errors.New("segment restart refused")

func restartRefused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRestartRefused, fmt.Sprintf(format, args...))
}

// RestartPlan is what a segment restart of the chain as it stands would record.
type RestartPlan struct {
	// Result is the walk the plan was taken from (BROKEN).
	Result *Result
	// FirstBrokenID is the first broken row of the current segment.
	FirstBrokenID uint64
	// Seq and Prev place the record in the seal list; Segment is the segment it
	// opens (the current one plus one).
	Seq     int
	Prev    string
	Segment int
	// DeploymentID is the trail's deployment (the record and the genesis
	// prev_hash are bound to it).
	DeploymentID string
	// Closed is the commitment to the current segment, from its first row (or
	// genesis row) through the head.
	Closed ClosedSegment
	// RollbackCheck is what detects a rollback to before the restart: the
	// caller sets it from the anchors it read (anchor_dir, anchor, witness),
	// or "none" when the operator acknowledged that nothing does (F8).
	RollbackCheck string
}

// planDigestFields are the record fields that describe the chain (F6).
type planDigestFields struct {
	Closed        ClosedSegment `json:"closed"`
	Reclosed      []Reclosed    `json:"reclosed"`
	Before        *SealCount    `json:"before"`
	LostEvents    int64         `json:"lost_events"`
	RollbackCheck string        `json:"rollback_check"`
}

// Digest is the plan digest the operator confirms with --plan: the SHA-256 of
// the canonical JSON of closed, reclosed, before, lost_events and
// rollback_check. closed.rows_digest covers every column of every row, so any
// change to the segment between the plan run and the confirm run changes it.
func (p *RestartPlan) Digest() string {
	b, err := json.Marshal(planDigestFields{Closed: p.Closed, Reclosed: []Reclosed{}, RollbackCheck: p.RollbackCheck})
	if err != nil {
		panic(err) // plain structs of strings and integers
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// RestartIdentity is who and why, as the operator typed it.
type RestartIdentity struct {
	At                    time.Time
	Operator, Approver    string
	OSUser, Host          string
	Reason, Evidence      string
	RecoveryKeyGeneration int
}

// Record builds the v 3 restart record of the plan (not signed, not stored).
// It returns nil when the record would not be well formed (restartShapeValid).
func (p *RestartPlan) Record(id RestartIdentity) *Seal {
	s := &Seal{V: 3, Seq: p.Seq, Prev: p.Prev, At: id.At.UTC(), Operator: strings.TrimSpace(id.Operator), OSUser: id.OSUser,
		Reason: strings.TrimSpace(id.Reason), Evidence: strings.ToLower(id.Evidence), Kind: SealKindRestart, Approver: strings.TrimSpace(id.Approver)}
	closed := p.Closed
	s.SegmentRestart = SegmentRestart{DeploymentID: p.DeploymentID, Host: id.Host, RecoveryKeyGeneration: id.RecoveryKeyGeneration,
		Plan: p.Digest(), Segment: p.Segment, Canon: CanonVersion, Closed: &closed, RollbackCheck: p.RollbackCheck}
	if !restartShapeValid(s) {
		return nil
	}
	return s
}

// SignSealLine encodes payload (a record's JSON) as one line of the
// audit_seals row, MACed under the checkpoint key key with key version kid, as
// internal/core.auditSealMAC signs it.
func SignSealLine(payload, key []byte, kid string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(auditSealDomain + kid + "\x00"))
	mac.Write(payload)
	return "aseal-v1\x1f" + base64.RawURLEncoding.EncodeToString(payload) + "\x1f" + kid + "\x1f" + hex.EncodeToString(mac.Sum(nil))
}

// PlanRestart walks db under opts (the checkpoint key is required) and plans a
// segment restart of its current segment. It refuses, writing nothing and
// naming the reason, every chain ADR-134 §4.3 says it may not restart, and
// one whose first broken row is not expectFirstBrokenID (0: not checked).
func PlanRestart(ctx context.Context, db *DB, opts Options, expectFirstBrokenID uint64) (*RestartPlan, error) {
	if len(opts.CheckpointKey) == 0 {
		return nil, restartRefused("the checkpoint key is required: a segment restart is planned from an authenticated walk")
	}
	r, err := Verify(ctx, db, opts)
	if err != nil {
		return nil, err
	}
	switch r.Verdict {
	case VerdictBroken:
	case VerdictIndeterminate:
		return nil, restartRefused("nothing to restart: the chain reads INDETERMINATE (%s); resolve that first (run a full verification)", r.Reason)
	default:
		return nil, restartRefused("nothing to restart: the chain reads %s", r.Verdict)
	}
	if r.ReasonCode == ReasonCodeLegacyHashEncoding {
		return nil, restartRefused("the chain is hashed with the pre-#1452 encoding: run 'keyorix audit migrate-chain-encoding', not a segment restart")
	}
	seals, err := loadSeals(ctx, db, opts)
	if err != nil {
		return nil, err
	}
	if seals.problem != "" || (len(seals.recs) > 0 && !seals.authenticated) {
		return nil, restartRefused("the audit seal record cannot be trusted (%s): an altered seal record is not restartable, restore a backup", seals.problem)
	}
	if r.FirstBrokenID == nil {
		return nil, restartRefused("the chain is broken, but not at a row (%s): this planner restarts a break of the current segment's rows only", r.Reason)
	}
	first := *r.FirstBrokenID
	if expectFirstBrokenID != 0 && first != expectFirstBrokenID {
		return nil, restartRefused("the chain breaks at #%d, not #%d: read the current report", first, expectFirstBrokenID)
	}

	anchor, err := authenticatedRetentionAnchor(ctx, db, opts)
	if err != nil {
		return nil, err
	}
	gaps := sealedGaps(seals.recs)
	p := &RestartPlan{Result: r, FirstBrokenID: first, Seq: len(seals.recs) + 1, Segment: 2, DeploymentID: r.seals.DeploymentID}
	if n := len(seals.recs); n > 0 {
		p.Prev = seals.recs[n-1].Digest()
	}
	if !ValidDeploymentID(p.DeploymentID) {
		return nil, restartRefused("the trail is not bound to a deployment id: the restart record and its genesis row are bound to one")
	}
	if anchor != nil {
		p.Closed.PurgedBefore = anchor.PurgedEvents
	}

	var from SegmentRow
	var genesis *genesisRef
	if restarts := restartRecs(seals.recs); len(restarts) > 0 {
		start, err := checkSegments(ctx, db, &Result{}, seals.recs, anchor, gaps)
		if err != nil {
			return nil, err
		}
		if start == nil || start.genesisID == 0 {
			return nil, restartRefused("the break is in a closed segment or its genesis row: a reclose (ADR-134 F9) is not built yet")
		}
		last := restarts[len(restarts)-1]
		from = SegmentRow{ID: start.genesisID, Hash: start.prevHash}
		genesis = &genesisRef{segment: last.Segment, digest: last.Digest(), deploymentID: last.DeploymentID}
		p.Segment = last.Segment + 1
	} else {
		from = SegmentRow{ID: r.Range.FromID, Hash: GenesisHash}
		if anchor != nil && anchor.RowID > from.ID {
			return nil, restartRefused("audit_events holds rows below #%d, the first row the signed retention anchor says survived a purge: "+
				"a closed segment must begin at the anchor (restore a backup)", anchor.RowID)
		}
		if anchor != nil && anchor.RowID == from.ID && anchor.EntryHash != "" {
			from.Hash = anchor.PrevHash
		}
	}
	if first < from.ID {
		return nil, restartRefused("the chain breaks at #%d, before the current segment (from #%d)", first, from.ID)
	}
	var current []sealedGap
	for _, g := range gaps {
		if g.ResumeID > from.ID {
			current = append(current, g)
		}
	}
	found, err := enumerateBreaks(ctx, db, from, r.Range.ToID, genesis, current, func(*AuditEventRow) {})
	if err != nil {
		return nil, err
	}
	if found.rowBreaks == 0 || found.breaks[0].ID != first {
		return nil, restartRefused("the walk breaks at #%d, but listing the breaks of the current segment does not start there (%s): "+
			"this planner restarts a break of the current segment's rows only", first, r.Reason)
	}
	if err := refuseRestartBreaks(ctx, db, found.breaks); err != nil {
		return nil, err
	}
	p.Closed.From, p.Closed.Tail = from, found.tail
	p.Closed.Rows, p.Closed.RowsDigest = found.rows, found.digest
	p.Closed.Breaks, p.Closed.BreakCount = found.breaks, found.rowBreaks
	return p, nil
}

// refuseRestartBreaks applies the per-break refusals: a row written by a newer
// binary (F12) and a break list accept-loss takes whole (requirement 6).
func refuseRestartBreaks(ctx context.Context, db *DB, breaks []SegmentBreak) error {
	missing := 0
	for _, b := range breaks {
		switch b.Kind {
		case BreakMissing:
			missing++
		case BreakUnknownVersion:
			rows, err := db.StreamAuditEvents(ctx, b.ID-1, 1)
			if err != nil {
				return err
			}
			if len(rows) == 1 && rows[0].ID == b.ID && rows[0].HashVersion != nil && int(*rows[0].HashVersion) > HashVersionGenesis {
				return restartRefused("audit event #%d carries hash_version %d, written by a newer binary: upgrade first", b.ID, *rows[0].HashVersion)
			}
		}
	}
	if missing == len(breaks) {
		return restartRefused("every break is a gap of lost rows: run 'keyorix-server admin audit accept-loss', not a segment restart")
	}
	return nil
}

// authenticatedRetentionAnchor reads the retention anchor and returns it only
// when it authenticates under the checkpoint key, as Verify reads it.
func authenticatedRetentionAnchor(ctx context.Context, db *DB, opts Options) (*RetentionAnchor, error) {
	raw, found, err := db.GetSystemMetadata(ctx, auditRetentionAnchorKey)
	if err != nil || !found {
		return nil, err
	}
	a, ok := ParseRetentionAnchorValue(raw)
	if !ok || !a.SigMatches(opts.CheckpointKey) {
		return nil, nil
	}
	return &RetentionAnchor{RowID: a.RowID, PrevHash: a.PrevHash, EntryHash: a.EntryHash, PurgedEvents: a.PurgedEvents}, nil
}
