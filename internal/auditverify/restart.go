package auditverify

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// Segment restarts (ADR-134): a seal record of v 3, kind "restart", closes the
// chain before closed.tail and commits to every column of every row of it
// (canonical row bytes v1, canon.go); a version 4 genesis row, the row with the
// lowest id after closed.tail, opens the next segment. The record and the
// genesis name each other: the genesis prev_hash is derived from the record's
// digest (GenesisPrevHash). No command writes them yet (AUDIT-RESTART-CMD-1);
// the online verifier in internal/core still refuses v 3 records (BROKEN).

// Kinds of SegmentBreak.
const (
	BreakModified           = "modified"
	BreakLinkage            = "linkage"
	BreakMissing            = "missing"
	BreakNullColumn         = "null_column"
	BreakControlEvent       = "control_event"
	BreakStateDiscontinuity = "state_discontinuity"
	BreakUnknownVersion     = "unknown_version"
)

// maxRecordedBreaks is how many breaks a record lists; break_count has all.
const maxRecordedBreaks = 1000

// genesisEventType is the event type of a segment's genesis row.
const genesisEventType = "system.audit_chain_restarted"

// SegmentRow names a row at a closed segment's edge: from carries the hash the
// segment starts from (Hash), tail the row's stored entry_hash (EntryHash).
type SegmentRow struct {
	ID        uint64 `json:"id"`
	Hash      string `json:"hash,omitempty"`
	EntryHash string `json:"entry_hash,omitempty"`
}

// SegmentPin is an authenticated pin on a row of a closed segment.
type SegmentPin struct {
	ID     uint64 `json:"id"`
	Hash   string `json:"hash"`
	Source string `json:"source"`
}

// SegmentBreak is one break of a closed segment, in the walk order of
// enumerateBreaks: state_discontinuity entries first (they name a state, not a
// row, State), then row breaks in id order. A missing break is reported on the
// first row after the missing ids, which it names (FromID..ThroughID) with the
// hash of the row before (BeforeHash) and its own (EntryHash).
type SegmentBreak struct {
	ID             uint64      `json:"id,omitempty"`
	Kind           string      `json:"kind"`
	EntryHash      string      `json:"entry_hash,omitempty"`
	FromID         uint64      `json:"from_id,omitempty"`
	ThroughID      uint64      `json:"through_id,omitempty"`
	BeforeHash     string      `json:"before_hash,omitempty"`
	State          string      `json:"state,omitempty"`
	PinnedOriginal *SegmentPin `json:"pinned_original,omitempty"`
}

// sameRowBreak compares what the walk can find again; PinnedOriginal is the
// planner's input, reported, not re-derived.
func sameRowBreak(a, b SegmentBreak) bool {
	return a.ID == b.ID && a.Kind == b.Kind && a.EntryHash == b.EntryHash && a.FromID == b.FromID &&
		a.ThroughID == b.ThroughID && a.BeforeHash == b.BeforeHash
}

// ClosedSegment is what a restart record commits to about the segment it closes.
type ClosedSegment struct {
	From         SegmentRow     `json:"from"`
	Tail         SegmentRow     `json:"tail"`
	Rows         int64          `json:"rows"`
	PurgedBefore int64          `json:"purged_before"`
	RowsDigest   string         `json:"rows_digest"`
	Pins         []SegmentPin   `json:"pins,omitempty"`
	Breaks       []SegmentBreak `json:"breaks,omitempty"`
	BreakCount   int64          `json:"break_count"`
}

// Reclosed is a reclose's new commitment to an earlier closed segment (F9).
type Reclosed struct {
	Segment    int            `json:"segment"`
	Seq        int            `json:"seq"`
	Rows       int64          `json:"rows"`
	RowsDigest string         `json:"rows_digest"`
	Pins       []SegmentPin   `json:"pins,omitempty"`
	Breaks     []SegmentBreak `json:"breaks,omitempty"`
	BreakCount int64          `json:"break_count"`
}

// SegmentRestart holds the fields only a restart record carries (ADR-134 §5.1).
type SegmentRestart struct {
	DeploymentID          string         `json:"deployment_id,omitempty"`
	Host                  string         `json:"host,omitempty"`
	RecoveryKeyGeneration int            `json:"recovery_key_generation,omitempty"`
	Plan                  string         `json:"plan,omitempty"`
	Segment               int            `json:"segment,omitempty"`
	Canon                 int            `json:"canon,omitempty"`
	Closed                *ClosedSegment `json:"closed,omitempty"`
	Reclosed              []Reclosed     `json:"reclosed,omitempty"`
	RollbackCheck         string         `json:"rollback_check,omitempty"`
}

func (s *SegmentRestart) empty() bool {
	return s.DeploymentID == "" && s.Host == "" && s.RecoveryKeyGeneration == 0 && s.Plan == "" && s.Segment == 0 &&
		s.Canon == 0 && s.Closed == nil && len(s.Reclosed) == 0 && s.RollbackCheck == ""
}

// restartShapeValid: kind restart, two different people, a valid deployment
// id, a plan digest, segment 2 or later, canon 1, a closed segment whose
// bounds, digest and break list are well formed, and nothing of a loss or a
// repair. A canon version this verifier does not know is refused.
func restartShapeValid(r *Seal) bool {
	if r.Kind != SealKindRestart || len(r.Rows) > 0 || len(r.Gaps) > 0 || r.Truncation != nil || len(r.Unpinned) > 0 {
		return false
	}
	op, ap := strings.TrimSpace(r.Operator), strings.TrimSpace(r.Approver)
	if op == "" || ap == "" || strings.EqualFold(op, ap) || !ValidDeploymentID(r.DeploymentID) || !isLowerSHA256Hex(r.Plan) {
		return false
	}
	if r.Segment < 2 || r.Canon != CanonVersion || r.Closed == nil {
		return false
	}
	switch r.RollbackCheck {
	case "anchor_dir", "anchor", "witness", "none":
	default:
		return false
	}
	c := r.Closed
	if c.From.ID == 0 || c.Tail.ID < c.From.ID || c.From.Hash == "" || c.Tail.EntryHash == "" || c.PurgedBefore < 0 {
		return false
	}
	if !commitmentShapeValid(c.Rows, c.RowsDigest, c.Breaks, c.BreakCount, c.From.ID, c.Tail.ID) {
		return false
	}
	for _, rc := range r.Reclosed {
		if rc.Segment < 1 || rc.Segment >= r.Segment-1 || rc.Seq < 1 || rc.Seq >= r.Seq ||
			!commitmentShapeValid(rc.Rows, rc.RowsDigest, rc.Breaks, rc.BreakCount, 0, ^uint64(0)) {
			return false
		}
	}
	return true
}

// commitmentShapeValid checks a segment commitment: at least one row (the
// tail), a digest, at most 1,000 listed breaks, state entries first and row
// entries in strictly ascending id order inside [from, tail], and a total no
// smaller than the list.
func commitmentShapeValid(rows int64, digest string, breaks []SegmentBreak, count int64, from, tail uint64) bool {
	if rows < 1 || !isLowerSHA256Hex(digest) || len(breaks) > maxRecordedBreaks || count < int64(len(breaks)) {
		return false
	}
	var prev uint64
	rowSeen := false
	for _, b := range breaks {
		switch b.Kind {
		case BreakStateDiscontinuity:
			if rowSeen || b.ID != 0 || b.State == "" {
				return false
			}
			continue
		case BreakModified, BreakLinkage, BreakNullColumn, BreakControlEvent, BreakUnknownVersion:
		case BreakMissing:
			if b.FromID == 0 || b.ThroughID < b.FromID || b.ThroughID >= b.ID {
				return false
			}
		default:
			return false
		}
		if b.ID < from || b.ID > tail || (rowSeen && b.ID <= prev) {
			return false
		}
		rowSeen, prev = true, b.ID
	}
	return true
}

// restartRecs are the restart records in seq order.
// purgedBreakInForce is internal/core's rule of the same name (#6099): an
// authenticated anchor's purged break is in force unless its first broken id
// is at or before the tail the newest authenticated restart record closed (a
// restart took it up: it was purged before that restart, or lies in a closed
// segment its record commits to).
func purgedBreakInForce(b *PurgedBreak, seals *loadedSeals) bool {
	if b == nil {
		return false
	}
	var tail uint64
	if seals != nil && seals.authenticated {
		if r := restartRecs(seals.recs); len(r) > 0 {
			tail = r[len(r)-1].Closed.Tail.ID
		}
	}
	return b.FirstBrokenID > tail
}

func restartRecs(recs []*Seal) []*Seal {
	var out []*Seal
	for _, r := range recs {
		if r.IsRestart() {
			out = append(out, r)
		}
	}
	return out
}

// SegmentReport is one segment of a restarted chain in the report (ADR-134
// §6.3), oldest first; the current segment is last.
type SegmentReport struct {
	Number int `json:"number"`
	// Seq is the seal record that holds the segment's commitment: the restart
	// record that closed it, or the newest reclose naming it (0 for the
	// current segment).
	Seq       int    `json:"seq,omitempty"`
	FromID    uint64 `json:"from_id,omitempty"`
	ThroughID uint64 `json:"through_id,omitempty"`
	// GenesisID is the segment's genesis row (0 for segment 1, or purged).
	GenesisID uint64 `json:"genesis_id,omitempty"`
	Closed    bool   `json:"closed"`
	// Verdict: a closed segment with a break reads BROKEN, one without VALID;
	// the current segment carries the walk's own verdict.
	Verdict       Verdict        `json:"verdict"`
	FirstBrokenID *uint64        `json:"first_broken_id,omitempty"`
	Rows          int64          `json:"rows"`
	Pins          []SegmentPin   `json:"pins,omitempty"`
	Unpinned      []IDRange      `json:"unpinned,omitempty"`
	Breaks        []SegmentBreak `json:"breaks,omitempty"`
	BreakCount    int64          `json:"break_count"`
	// Status: "as_recorded", "purged" (whole, by a sanctioned purge through
	// PurgedThrough), "changed" (BROKEN), or "current".
	Status        string `json:"status"`
	PurgedThrough uint64 `json:"purged_through,omitempty"`
}

// IDRange is an inclusive range of audit event ids.
type IDRange struct {
	From    uint64 `json:"from_id"`
	Through uint64 `json:"through_id"`
}

// closedReport is the report of closed segment number, committed by seq.
func closedReport(number, seq int, c *ClosedSegment, rows int64, pins []SegmentPin, breaks []SegmentBreak, count int64) SegmentReport {
	rep := SegmentReport{Number: number, Seq: seq, FromID: c.From.ID, ThroughID: c.Tail.ID, Closed: true, Verdict: VerdictValid,
		Rows: rows, Pins: pins, Breaks: breaks, BreakCount: count}
	if count > 0 {
		rep.Verdict = VerdictBroken
	}
	// Each stretch between row breaks is pinned through its highest pin, the
	// rest of it unpinned (F14).
	at := c.From.ID
	stretch := func(through uint64) {
		if through < at {
			return
		}
		var pinned uint64
		for _, p := range pins {
			if p.ID >= at && p.ID <= through && p.ID > pinned {
				pinned = p.ID
			}
		}
		if lo := max(at, pinned+1); lo <= through {
			rep.Unpinned = append(rep.Unpinned, IDRange{From: lo, Through: through})
		}
	}
	for _, b := range breaks {
		if b.Kind == BreakStateDiscontinuity {
			continue
		}
		if rep.FirstBrokenID == nil {
			id := b.ID
			rep.FirstBrokenID = &id
		}
		stretch(b.ID - 1)
		at = b.ID + 1
	}
	stretch(c.Tail.ID)
	return rep
}

// segmentStart is where the walk of the current segment begins: after the
// newest record's tail, at its genesis row (GenesisID 0 when a sanctioned
// purge removed it), whose prev_hash is PrevHash.
type segmentStart struct {
	afterID   uint64
	genesisID uint64
	prevHash  string
	// closedRows is how many rows the closed segments still hold: the walk of
	// the current segment adds them to its own count of the table.
	closedRows int64
	// closedChained is the certified count of the closed segments that are not
	// purged (the sum of their closed.rows).
	closedChained int64
}

// checkSegments applies the walk rules of ADR-134 §6.1 to the closed segments
// and the genesis rows of authenticated restart records, before the walk of the
// current segment. It returns where that walk starts, or nil when there is no
// restart record or the chain already reads BROKEN.
func checkSegments(ctx context.Context, db *DB, result *Result, recs []*Seal, anchor *RetentionAnchor, gaps []sealedGap) (*segmentStart, error) {
	restarts := restartRecs(recs)
	if len(restarts) == 0 {
		return nil, nil
	}
	broken := func(id uint64, reason string) (*segmentStart, error) {
		if id != 0 {
			result.FirstBrokenID = &id
		}
		result.escalate(VerdictBroken, reason)
		return nil, nil
	}
	var anchorRow uint64
	if anchor != nil {
		anchorRow = anchor.RowID
	}
	for i, r := range restarts {
		if r.Segment != i+2 {
			if i > 0 && r.Segment == restarts[i-1].Segment {
				return broken(0, fmt.Sprintf("seal #%d and seal #%d both name segment %d: two segment restart records for one segment", restarts[i-1].Seq, r.Seq, r.Segment))
			}
			return broken(0, fmt.Sprintf("seal #%d opens segment %d, but it is segment restart #%d: segments are numbered 2, 3, ... in record order", r.Seq, r.Segment, i+1))
		}
		if r.DeploymentID != restarts[0].DeploymentID {
			return broken(0, fmt.Sprintf("seal #%d names deployment %s, seal #%d %s: segment restart records of two deployments", restarts[0].Seq,
				DeploymentFingerprint(restarts[0].DeploymentID), r.Seq, DeploymentFingerprint(r.DeploymentID)))
		}
		if i > 0 && r.Closed.From.ID <= restarts[i-1].Closed.Tail.ID {
			return broken(0, fmt.Sprintf("seal #%d closes a segment starting at #%d, not after the tail #%d of the segment before it", r.Seq, r.Closed.From.ID, restarts[i-1].Closed.Tail.ID))
		}
	}

	// commitment is the newest commitment to closed segment k (1-based): its
	// own record's, or that of the newest reclose naming it.
	commitment := func(k int) (Reclosed, int) {
		c := restarts[k-1].Closed
		got, seq := Reclosed{Segment: k, Seq: restarts[k-1].Seq, Rows: c.Rows, RowsDigest: c.RowsDigest, Pins: c.Pins, Breaks: c.Breaks, BreakCount: c.BreakCount}, restarts[k-1].Seq
		for _, later := range restarts[k:] {
			for _, rc := range later.Reclosed {
				if rc.Segment == k && rc.Seq == restarts[k-1].Seq {
					got, seq = rc, later.Seq
				}
			}
		}
		return got, seq
	}

	start := &segmentStart{}
	// Rows before closed segment 1 were never committed: none may exist.
	if first := restarts[0].Closed.From.ID; anchorRow <= first {
		n, err := db.CountAuditEventsThrough(ctx, first-1)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			return broken(0, fmt.Sprintf("audit_events holds %d row(s) before #%d, where closed segment 1 begins: rows inserted after segment restart #1", n, first))
		}
	}
	var purgedRows int64 // rows of whole closed segments purged, newest last
	var genesisID uint64 // the genesis row of segment k+1 (0: segment 1, or purged)
	for k, r := range restarts {
		seg := k + 1
		c := r.Closed
		com, seq := commitment(seg)
		rep := closedReport(seg, seq, c, com.Rows, com.Pins, com.Breaks, com.BreakCount)
		switch {
		case anchorRow > c.Tail.ID:
			rep.Status, rep.PurgedThrough = "purged", anchorRow-1
			purgedRows += com.Rows
		case anchorRow > c.From.ID:
			result.Segments = append(result.Segments, rep)
			return broken(anchorRow, fmt.Sprintf("a purge cut into closed segment %d: the signed retention anchor starts the chain at #%d, inside #%d..#%d "+
				"(a purge removes a closed segment whole or not at all)", seg, anchorRow, c.From.ID, c.Tail.ID))
		default:
			var segGaps []sealedGap
			for _, g := range gaps {
				if g.seq < r.Seq && g.ResumeID > c.From.ID && g.ResumeID <= c.Tail.ID {
					segGaps = append(segGaps, g)
				}
			}
			var genesis *genesisRef
			if seg > 1 {
				prev := restarts[k-1]
				genesis = &genesisRef{segment: seg, digest: prev.Digest(), deploymentID: prev.DeploymentID}
			}
			found, err := enumerateBreaks(ctx, db, c.From, c.Tail.ID, genesis, segGaps, func(e *AuditEventRow) { collectChainEvent(result, e) })
			if err != nil {
				return nil, err
			}
			start.closedRows += found.rows
			start.closedChained += com.Rows
			if why := found.differsFrom(c, com); why != "" {
				rep.Status = "changed"
				result.Segments = append(result.Segments, rep)
				return broken(0, fmt.Sprintf("closed segment %d changed after segment restart #%d (seal #%d): %s", seg, k+1, seq, why))
			}
			rep.Status = "as_recorded"
		}
		rep.GenesisID, genesisID = genesisID, 0

		// The genesis of the next segment: the lowest id after the tail.
		g, err := db.StreamAuditEvents(ctx, c.Tail.ID, 1)
		if err != nil {
			return nil, err
		}
		prevHash := GenesisPrevHash(r.DeploymentID, r.Segment, r.Digest())
		isGenesis := len(g) == 1 && g[0].HashVersion != nil && *g[0].HashVersion == HashVersionGenesis
		switch {
		case isGenesis && g[0].PrevHash == prevHash && g[0].EventType == genesisEventType && g[0].nullColumn == "" &&
			g[0].EntryHash == ComputeGenesisEntryHash(g[0], prevHash, r.Segment, r.Digest()):
			genesisID = g[0].ID
		case isGenesis:
			result.Segments = append(result.Segments, rep)
			return broken(g[0].ID, fmt.Sprintf("audit event #%d, the genesis row of segment %d, does not match segment restart #%d (seal #%d): "+
				"its prev_hash, entry_hash or event type is not the one the record derives", g[0].ID, r.Segment, k+1, r.Seq))
		case anchorRow > c.Tail.ID && (len(g) == 0 || g[0].ID >= anchorRow):
			// A sanctioned purge removed the genesis row; the first survivor
			// is not a version 4 row (§10.1).
		case len(g) == 0:
			result.Segments = append(result.Segments, rep)
			return broken(0, fmt.Sprintf("the genesis row of segment %d is missing: no audit event follows #%d, the tail segment restart #%d (seal #%d) closed, "+
				"and no signed retention anchor proves it purged", r.Segment, c.Tail.ID, k+1, r.Seq))
		default:
			result.Segments = append(result.Segments, rep)
			return broken(g[0].ID, fmt.Sprintf("audit event #%d follows #%d, the tail segment restart #%d (seal #%d) closed, but is not the genesis row of segment %d "+
				"(a row inserted between the tail and the genesis, or the genesis row was removed)", g[0].ID, c.Tail.ID, k+1, r.Seq, r.Segment))
		}
		result.Segments = append(result.Segments, rep)
		if k+1 < len(restarts) {
			next := restarts[k+1].Closed.From
			if genesisID != 0 && (next.ID != genesisID || next.Hash != prevHash) {
				return broken(next.ID, fmt.Sprintf("seal #%d closes segment %d from #%d, but its genesis row is #%d with the derived prev_hash of seal #%d",
					restarts[k+1].Seq, r.Segment, next.ID, genesisID, r.Seq))
			}
		} else {
			start.afterID, start.genesisID, start.prevHash = c.Tail.ID, genesisID, prevHash
		}
	}
	// Whole-segment purges: the anchor's count rose by at least the rows of
	// every closed segment purged since that segment's record (F10).
	if purgedRows > 0 && anchor != nil {
		var since int64
		for k, r := range slices.Backward(restarts) {
			if result.Segments[k].Status != "purged" {
				continue
			}
			since += result.Segments[k].Rows
			if got := anchor.PurgedEvents - r.Closed.PurgedBefore; got < since {
				return broken(0, fmt.Sprintf("the signed retention anchor counts %d purged event(s) since segment restart #%d recorded %d, "+
					"but the closed segments purged since then held %d: the purge does not account for the rows of a whole closed segment",
					got, k+1, r.Closed.PurgedBefore, since))
			}
		}
	}
	return start, nil
}

// reportCurrentSegment appends the current segment to the report, with the
// verdict the run reached for it (the closed segments are as recorded when the
// run gets here).
func reportCurrentSegment(result *Result, start *segmentStart) {
	if start == nil {
		return
	}
	last := result.Segments[len(result.Segments)-1]
	rep := SegmentReport{Number: last.Number + 1, GenesisID: start.genesisID, Verdict: result.Verdict, Status: "current",
		Rows: result.ChainedEvents - start.closedChained, FirstBrokenID: result.FirstBrokenID}
	if result.Range.ToID > start.afterID {
		rep.FromID, rep.ThroughID = max(start.afterID+1, result.retentionAnchorRowID), result.Range.ToID
	}
	result.Segments = append(result.Segments, rep)
}

// restartedReason is the reason of a RESTARTED verdict.
func restartedReason(result *Result, restarts, losses, repairs int) string {
	var purged, closed int
	for _, s := range result.Segments {
		switch s.Status {
		case "purged":
			purged++
		case "as_recorded":
			closed++
		}
	}
	why := fmt.Sprintf("the audit chain was restarted: %d segment restart(s); %d closed segment(s) verify byte for byte against their "+
		"segment restart records", restarts, closed)
	if purged > 0 {
		why += fmt.Sprintf(" and %d were purged whole by retention", purged)
	}
	why += fmt.Sprintf(", and the current segment %d walks cleanly from its genesis row", restarts+1)
	if losses > 0 || repairs > 0 {
		why += fmt.Sprintf("; %d accepted loss(es) and %d repair(s) are recorded as well", losses, repairs)
	}
	return why + ". The chain was broken at least once and is never reported valid again"
}

// checkRestartDeployment binds every restart record to the trail's deployment
// (after bindDeployment): a record replayed from another deployment that
// shares the key files names another id.
func checkRestartDeployment(result *Result, recs []*Seal) {
	for _, r := range restartRecs(recs) {
		if r.DeploymentID != result.seals.DeploymentID {
			result.escalate(VerdictBroken, deploymentMismatch(fmt.Sprintf("segment restart record seal #%d", r.Seq), r.DeploymentID, result))
			return
		}
	}
}

// genesisRef identifies the genesis row a closed segment (2 or later) begins with.
type genesisRef struct {
	segment      int
	digest       string
	deploymentID string
}

// foundSegment is what enumerateBreaks read from one closed segment.
type foundSegment struct {
	rows      int64
	digest    string
	tail      SegmentRow
	breaks    []SegmentBreak // first maxRecordedBreaks row breaks
	rowBreaks int64          // total row breaks
}

// differsFrom compares the segment as found with its commitment; "" when equal.
// State entries are not rows: the list's row entries must be the first breaks
// found, as many as fit after the state entries, and break_count must be the
// state entries plus every row break.
func (f *foundSegment) differsFrom(c *ClosedSegment, com Reclosed) string {
	recorded, count := com.Breaks, com.BreakCount
	switch {
	case f.rows != com.Rows:
		return fmt.Sprintf("it holds %d row(s), the record %d (rows inserted or deleted)", f.rows, com.Rows)
	case f.tail.ID != c.Tail.ID || f.tail.EntryHash != c.Tail.EntryHash:
		return fmt.Sprintf("its last row is #%d, the record names #%d with its entry_hash (rows deleted, or the tail rewritten)", f.tail.ID, c.Tail.ID)
	case f.digest != com.RowsDigest:
		return "the canonical bytes of its rows no longer hash to the recorded rows_digest (a column of a row was edited)"
	}
	var state int
	for _, b := range recorded {
		if b.Kind == BreakStateDiscontinuity {
			state++
		}
	}
	rowRec := recorded[state:]
	want := min(len(f.breaks), maxRecordedBreaks-state)
	if len(rowRec) != want || !slices.EqualFunc(rowRec, f.breaks[:want], sameRowBreak) {
		return "the breaks found are not the breaks the record lists"
	}
	if count != int64(state)+f.rowBreaks {
		return fmt.Sprintf("%d break(s) found, the record counts %d", int64(state)+f.rowBreaks, count)
	}
	return ""
}

// enumerateBreaks walks the rows of one closed segment, from.ID through tailID,
// without stopping at a break: every row goes into rows_digest, and every
// break is classified (one per row, first match):
//   - null_column: no entry_hash, or NULL in a column the server never writes NULL
//   - unknown_version: the version registry refuses the row (hash_version.go),
//     a version 4 row anywhere but at the segment's genesis included
//   - missing: prev_hash does not link and ids were skipped before the row
//   - linkage: prev_hash does not link, no id skipped
//   - control_event / modified: the row does not recompute (control_event for
//     an event type of the system.audit_ family)
//
// After a break the walk continues from the row's stored entry_hash. Leading
// rows without an entry_hash and version are unchained legacy rows, not
// breaks. A gap an earlier loss record sealed (gaps) is not a break, nor a row
// in the pre-#1452 encoding.
//
// verified is called for every row that is not a break, in id order.
func enumerateBreaks(ctx context.Context, db *DB, from SegmentRow, tailID uint64, genesis *genesisRef, gaps []sealedGap, verified func(*AuditEventRow)) (*foundSegment, error) {
	f := &foundSegment{}
	d := newRowsDigest()
	prevHash := from.Hash
	var versions hashVersionWalk
	started, skipLink := false, false
	var lastID uint64
	add := func(b SegmentBreak) {
		f.rowBreaks++
		if len(f.breaks) < maxRecordedBreaks {
			f.breaks = append(f.breaks, b)
		}
	}
	after := from.ID - 1
	for after < tailID {
		batch, err := db.StreamAuditEvents(ctx, after, DefaultBatchSize)
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
		for _, e := range batch {
			if e.ID > tailID {
				after = tailID
				break
			}
			after = e.ID
			d.add(e)
			f.rows++
			f.tail = SegmentRow{ID: e.ID, EntryHash: e.EntryHash}
			link := lastID
			lastID = e.ID
			if genesis != nil && link == 0 {
				// The genesis row; checkSegments checked it against its record.
				started, versions.versioned, prevHash = true, true, e.EntryHash
				if e.ID != from.ID || e.PrevHash != from.Hash || e.HashVersion == nil || *e.HashVersion != HashVersionGenesis ||
					e.EntryHash != ComputeGenesisEntryHash(e, from.Hash, genesis.segment, genesis.digest) {
					add(SegmentBreak{ID: e.ID, Kind: BreakUnknownVersion, EntryHash: e.EntryHash})
				}
				continue
			}
			if !started {
				if e.EntryHash == "" && e.HashVersion == nil {
					continue
				}
				started = true
			}
			skip := skipLink
			skipLink = false
			switch {
			case e.EntryHash == "" || e.nullColumn != "":
				add(SegmentBreak{ID: e.ID, Kind: BreakNullColumn, EntryHash: e.EntryHash})
				skipLink = e.EntryHash == ""
			case versions.check(e) != "":
				add(SegmentBreak{ID: e.ID, Kind: BreakUnknownVersion, EntryHash: e.EntryHash})
			case !skip && e.PrevHash != prevHash && !sealedGapLinks(gaps, link, prevHash, e):
				if link != 0 && e.ID > link+1 {
					add(SegmentBreak{ID: e.ID, Kind: BreakMissing, EntryHash: e.EntryHash, FromID: link + 1, ThroughID: e.ID - 1, BeforeHash: prevHash})
				} else {
					add(SegmentBreak{ID: e.ID, Kind: BreakLinkage, EntryHash: e.EntryHash})
				}
			case ComputeEntryHash(e, e.PrevHash) != e.EntryHash &&
				(e.HashVersion != nil || ComputeEntryHashPre1452(e, e.PrevHash) != e.EntryHash):
				kind := BreakModified
				if strings.HasPrefix(e.EventType, auditControlTypePrefix) {
					kind = BreakControlEvent
				}
				add(SegmentBreak{ID: e.ID, Kind: kind, EntryHash: e.EntryHash})
			default:
				verified(e)
			}
			prevHash = e.EntryHash
		}
		if len(batch) < DefaultBatchSize {
			break
		}
	}
	f.digest = d.sum()
	return f, nil
}

// auditControlTypePrefix is the event type family of the chain's own control
// events (internal/core.auditControlTypePrefix).
const auditControlTypePrefix = "system.audit_"

// sealedGapLinks reports whether e resumes a gap an earlier loss record sealed
// exactly where the walk stands: after row lastID with hash prevHash, at e
// with the recorded hash.
func sealedGapLinks(gaps []sealedGap, lastID uint64, prevHash string, e *AuditEventRow) bool {
	for _, g := range gaps {
		if g.ResumeID == e.ID && g.LastGoodID == lastID && g.LastGoodHash == prevHash && g.ResumeHash == e.EntryHash {
			return true
		}
	}
	return false
}
