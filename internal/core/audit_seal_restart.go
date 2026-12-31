package core

// Segment restarts (ADR-134): a seal record of v 3, kind "restart", closes
// the chain through closed.tail and commits to every column of every row of
// it (canonical row bytes v1, rows_digest); a version 4 genesis row, the row
// with the lowest id after closed.tail, opens the next segment, its prev_hash
// derived from the record's digest. The server reads such a chain
// (walkRestartedChain) as "restarted", never valid; it writes no restart
// (AUDIT-RESTART-CMD-1). The offline verifier carries the independent copy of
// these rules (internal/auditverify/restart.go); TestDifferential_RestartSeal
// holds the two to the same verdicts.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// auditSealKindRestart is declared in audit_integrity_notice.go.
const (
	// auditCanonVersion is the canonical row bytes version this server reads.
	auditCanonVersion = 1
	// auditMaxRecordedBreaks is how many breaks a record lists.
	auditMaxRecordedBreaks = 1000
)

// auditSegRow names a row at a closed segment's edge.
type auditSegRow struct {
	ID        uint   `json:"id"`
	Hash      string `json:"hash,omitempty"`
	EntryHash string `json:"entry_hash,omitempty"`
}

// auditSegPin is an authenticated pin on a row of a closed segment.
type auditSegPin struct {
	ID     uint   `json:"id"`
	Hash   string `json:"hash"`
	Source string `json:"source"`
}

// auditSegBreak is one recorded break of a closed segment.
type auditSegBreak struct {
	ID             uint         `json:"id,omitempty"`
	Kind           string       `json:"kind"`
	EntryHash      string       `json:"entry_hash,omitempty"`
	FromID         uint         `json:"from_id,omitempty"`
	ThroughID      uint         `json:"through_id,omitempty"`
	BeforeHash     string       `json:"before_hash,omitempty"`
	State          string       `json:"state,omitempty"`
	PinnedOriginal *auditSegPin `json:"pinned_original,omitempty"`
}

// auditClosedSeg is what a restart record commits to about the segment it closes.
type auditClosedSeg struct {
	From         auditSegRow     `json:"from"`
	Tail         auditSegRow     `json:"tail"`
	Rows         int64           `json:"rows"`
	PurgedBefore int64           `json:"purged_before"`
	RowsDigest   string          `json:"rows_digest"`
	Pins         []auditSegPin   `json:"pins,omitempty"`
	Breaks       []auditSegBreak `json:"breaks,omitempty"`
	BreakCount   int64           `json:"break_count"`
}

// auditReclosed is a reclose's new commitment to an earlier closed segment.
type auditReclosed struct {
	Segment    int             `json:"segment"`
	Seq        int             `json:"seq"`
	Rows       int64           `json:"rows"`
	RowsDigest string          `json:"rows_digest"`
	Pins       []auditSegPin   `json:"pins,omitempty"`
	Breaks     []auditSegBreak `json:"breaks,omitempty"`
	BreakCount int64           `json:"break_count"`
}

// auditSegmentRestart holds the fields only a restart record carries (ADR-134
// §5.1), embedded in auditSeal with the same JSON names.
type auditSegmentRestart struct {
	DeploymentID          string          `json:"deployment_id,omitempty"`
	Host                  string          `json:"host,omitempty"`
	RecoveryKeyGeneration int             `json:"recovery_key_generation,omitempty"`
	Plan                  string          `json:"plan,omitempty"`
	Segment               int             `json:"segment,omitempty"`
	Canon                 int             `json:"canon,omitempty"`
	Closed                *auditClosedSeg `json:"closed,omitempty"`
	Reclosed              []auditReclosed `json:"reclosed,omitempty"`
	RollbackCheck         string          `json:"rollback_check,omitempty"`
}

func (s *auditSegmentRestart) empty() bool {
	return s.DeploymentID == "" && s.Host == "" && s.RecoveryKeyGeneration == 0 && s.Plan == "" && s.Segment == 0 &&
		s.Canon == 0 && s.Closed == nil && len(s.Reclosed) == 0 && s.RollbackCheck == ""
}

func (s *auditSeal) isRestart() bool { return s.Kind == auditSealKindRestart }

// auditRestartShapeValid: kind restart, two different people, a valid
// deployment id, a plan digest, segment 2 or later, canon 1, a closed segment
// whose bounds, digest and break list are well formed, and nothing of a loss
// or a repair. A canon version this server does not know is refused.
func auditRestartShapeValid(r *auditSeal) bool {
	if r.Kind != auditSealKindRestart || len(r.Rows) > 0 || len(r.Gaps) > 0 || r.Truncation != nil || len(r.Unpinned) > 0 {
		return false
	}
	op, ap := strings.TrimSpace(r.Operator), strings.TrimSpace(r.Approver)
	if op == "" || ap == "" || strings.EqualFold(op, ap) || !validAuditDeploymentID(r.DeploymentID) || !isSHA256Hex(r.Plan) {
		return false
	}
	if r.Segment < 2 || r.Canon != auditCanonVersion || r.Closed == nil {
		return false
	}
	switch r.RollbackCheck {
	case "anchor_dir", "anchor", "witness", "none":
	default:
		return false
	}
	c := r.Closed
	if c.From.ID == 0 || c.Tail.ID < c.From.ID || c.From.Hash == "" || c.Tail.EntryHash == "" || c.PurgedBefore < 0 ||
		!auditCommitmentShapeValid(c.Rows, c.RowsDigest, c.Breaks, c.BreakCount, c.From.ID, c.Tail.ID) {
		return false
	}
	for _, rc := range r.Reclosed {
		if rc.Segment < 1 || rc.Segment >= r.Segment-1 || rc.Seq < 1 || rc.Seq >= r.Seq ||
			!auditCommitmentShapeValid(rc.Rows, rc.RowsDigest, rc.Breaks, rc.BreakCount, 0, ^uint(0)) {
			return false
		}
	}
	return true
}

// auditCommitmentShapeValid checks a segment commitment: at least one row, a
// digest, at most 1,000 listed breaks, state entries first and row entries in
// strictly ascending id order inside [from, tail], and a total no smaller
// than the list.
func auditCommitmentShapeValid(rows int64, digest string, breaks []auditSegBreak, count int64, from, tail uint) bool {
	if rows < 1 || !isSHA256Hex(digest) || len(breaks) > auditMaxRecordedBreaks || count < int64(len(breaks)) {
		return false
	}
	var prev uint
	rowSeen := false
	for _, b := range breaks {
		switch b.Kind {
		case "state_discontinuity":
			if rowSeen || b.ID != 0 || b.State == "" {
				return false
			}
			continue
		case "modified", "linkage", "null_column", "control_event", "unknown_version":
		case "missing":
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

// restarts returns the restart records in seq order.
func (s *auditSealSet) restarts() []*auditSeal {
	var out []*auditSeal
	for _, r := range s.recs {
		if r.isRestart() {
			out = append(out, r)
		}
	}
	return out
}

// newestClosedTail is the tail the newest restart record closed, 0 without
// one or when the seal list does not authenticate (the chain then reads
// broken on its own).
func (s *auditSealSet) newestClosedTail() uint {
	if s == nil || s.problem != "" {
		return 0
	}
	r := s.restarts()
	if len(r) == 0 {
		return 0
	}
	return r[len(r)-1].Closed.Tail.ID
}

// boundAuditDeploymentID is this process's deployment id ("" while unbound),
// read under auditSealMu: loadAuditSeals may adopt it on another goroutine.
func (c *KeyorixCore) boundAuditDeploymentID() string {
	c.auditSealMu.Lock()
	defer c.auditSealMu.Unlock()
	return c.auditDeploymentID
}

// walkRestartedChain is walkAuditChain's walk of a chain with restart records
// (ADR-134 §6.1). From the chain start (AfterID 0) every closed segment is
// re-read and recommitted and every genesis row checked
// (checkAuditSegments), then the current segment is walked from its genesis
// row (or from the retention anchor when a sanctioned purge removed it). A
// walk seeded past the newest genesis is the plain walk, which accepts that
// genesis as its seed; one seeded inside a closed segment reads broken (it
// was certified before the restart).
func (c *KeyorixCore) walkRestartedChain(ctx context.Context, seg storage.AuditChainSegment, set *auditSealSet, restarts []*auditSeal) (*storage.AuditChainVerification, error) {
	last := restarts[len(restarts)-1]
	seg.Genesis = &storage.AuditChainGenesis{AfterTailID: last.Closed.Tail.ID, DeploymentID: last.DeploymentID, Segment: last.Segment, RecordDigest: last.digest()}
	var gaps []sealedGap
	for _, g := range set.gaps() {
		if g.ResumeID > last.Closed.Tail.ID {
			gaps = append(gaps, g)
		}
	}
	dep := c.boundAuditDeploymentID()
	for _, r := range restarts {
		if dep != "" && r.DeploymentID != dep {
			return sealedWalkBroken(&storage.AuditChainVerification{}, 0, fmt.Sprintf(
				"segment restart record seal #%d names deployment %s, but this database belongs to deployment %s (a record replayed from another deployment)",
				r.Seq, auditDeploymentFingerprint(r.DeploymentID), auditDeploymentFingerprint(dep))), nil
		}
	}
	if seg.AfterID > 0 {
		if seg.AfterID <= last.Closed.Tail.ID {
			return sealedWalkBroken(&storage.AuditChainVerification{}, seg.AfterID, fmt.Sprintf(
				"audit event #%d, the starting point of this walk, lies in a segment that segment restart seal #%d closed (through #%d): "+
					"it was certified before the restart, and only a full verification reads closed segments", seg.AfterID, last.Seq, last.Closed.Tail.ID)), nil
		}
		return c.walkAuditChainGaps(ctx, seg, gaps)
	}
	start, broken, err := c.checkAuditSegments(ctx, c.storage, restarts, set.gaps(), seg.Anchor)
	if err != nil || broken != nil {
		return broken, err
	}
	cur := seg
	if start.genesisID != 0 {
		cur.AfterID, cur.SeedHash, cur.Anchor = start.genesisID, start.genesisHash, nil
		if cur.ThroughID != 0 && cur.ThroughID < start.genesisID {
			cur.ThroughID = start.genesisID
		}
	}
	out, err := c.walkAuditChainGaps(ctx, cur, gaps)
	if err != nil {
		return nil, err
	}
	applyPurgedBreak(out, seg.Anchor, last.Closed.Tail.ID)
	if start.genesisID != 0 {
		out.ChainedEvents++ // the genesis row, pinned and checked, not counted by the walk
	}
	out.ChainedEvents += start.closedChained
	return out, nil
}

// auditSegmentStart is where the walk of the current segment begins: its
// genesis row (0 when a sanctioned purge removed it) and that row's
// entry_hash, with the certified count of the closed segments not purged.
type auditSegmentStart struct {
	genesisID     uint
	genesisHash   string
	closedChained int64
}

// checkAuditSegments applies ADR-134 §6.1 to the closed segments and genesis
// rows of restarts (authenticated, in seq order), reading through st (the
// store, or the retention purge's transaction): broken is set when the chain
// reads broken. The rules and their order are auditverify.checkSegments'.
func (c *KeyorixCore) checkAuditSegments(ctx context.Context, st storage.Storage, restarts []*auditSeal, gaps []sealedGap, anchor *storage.AuditChainAnchor) (*auditSegmentStart, *storage.AuditChainVerification, error) { // nosemgrep: keyorix-unbounded-bulk-slice-param -- restarts are authenticated seal records (checkpoint-key MAC, offline writes only), not request input
	brokenAt := func(id uint, reason string) (*auditSegmentStart, *storage.AuditChainVerification, error) {
		return nil, sealedWalkBroken(&storage.AuditChainVerification{}, id, reason), nil
	}
	var anchorRow uint
	if anchor != nil {
		anchorRow = anchor.RowID
	}
	for i, r := range restarts {
		if r.Segment != i+2 {
			if i > 0 && r.Segment == restarts[i-1].Segment {
				return brokenAt(0, fmt.Sprintf("seal #%d and seal #%d both name segment %d: two segment restart records for one segment", restarts[i-1].Seq, r.Seq, r.Segment))
			}
			return brokenAt(0, fmt.Sprintf("seal #%d opens segment %d, but it is segment restart #%d: segments are numbered 2, 3, ... in record order", r.Seq, r.Segment, i+1))
		}
		if r.DeploymentID != restarts[0].DeploymentID {
			return brokenAt(0, fmt.Sprintf("seal #%d and seal #%d name different deployments: segment restart records of two deployments", restarts[0].Seq, r.Seq))
		}
		if i > 0 && r.Closed.From.ID <= restarts[i-1].Closed.Tail.ID {
			return brokenAt(0, fmt.Sprintf("seal #%d closes a segment starting at #%d, not after the tail #%d of the segment before it", r.Seq, r.Closed.From.ID, restarts[i-1].Closed.Tail.ID))
		}
	}
	// commitment is the newest commitment to closed segment k (1-based).
	commitment := func(k int) (auditReclosed, int) {
		cl := restarts[k-1].Closed
		got, seq := auditReclosed{Segment: k, Seq: restarts[k-1].Seq, Rows: cl.Rows, RowsDigest: cl.RowsDigest, Pins: cl.Pins, Breaks: cl.Breaks, BreakCount: cl.BreakCount}, restarts[k-1].Seq
		for _, later := range restarts[k:] {
			for _, rc := range later.Reclosed {
				if rc.Segment == k && rc.Seq == restarts[k-1].Seq {
					got, seq = rc, later.Seq
				}
			}
		}
		return got, seq
	}
	// Rows before closed segment 1 were never committed: none may exist.
	if first := restarts[0].Closed.From.ID; anchorRow <= first && first > 1 {
		after, upTo := uint(0), first-1
		below, _, err := st.GetAuditLogs(ctx, &storage.AuditFilter{AfterID: &after, UpToID: &upTo, Ascending: true, PageSize: 1})
		if err != nil {
			return nil, nil, err
		}
		if len(below) > 0 {
			return brokenAt(0, fmt.Sprintf("audit_events holds row(s) before #%d, where closed segment 1 begins: rows inserted after segment restart #1", first))
		}
	}
	start := &auditSegmentStart{}
	purged := make([]bool, len(restarts))
	var genesisID uint
	var genesisHash string
	for k, r := range restarts {
		seg, cl := k+1, r.Closed
		com, seq := commitment(seg)
		q := storage.AuditClosedSegmentQuery{FromID: cl.From.ID, FromHash: cl.From.Hash, TailID: cl.Tail.ID,
			Next: storage.AuditChainGenesis{AfterTailID: cl.Tail.ID, DeploymentID: r.DeploymentID, Segment: r.Segment, RecordDigest: r.digest()}}
		for _, g := range gaps {
			if g.Seq < r.Seq && g.ResumeID > cl.From.ID && g.ResumeID <= cl.Tail.ID {
				q.Gaps = append(q.Gaps, storage.AuditSegmentGap{LastGoodID: g.LastGoodID, LastGoodHash: g.LastGoodHash, ResumeID: g.ResumeID, ResumeHash: g.ResumeHash})
			}
		}
		if seg > 1 {
			prev := restarts[k-1]
			q.Own = &storage.AuditChainGenesis{AfterTailID: prev.Closed.Tail.ID, DeploymentID: prev.DeploymentID, Segment: seg, RecordDigest: prev.digest()}
		}
		found, err := st.CommitAuditClosedSegment(ctx, q)
		if err != nil {
			return nil, nil, err
		}
		switch {
		case anchorRow > cl.Tail.ID:
			purged[k] = true
		case anchorRow > cl.From.ID:
			return brokenAt(anchorRow, fmt.Sprintf("a purge cut into closed segment %d: the signed retention anchor starts the chain at #%d, inside #%d..#%d "+
				"(a purge removes a closed segment whole or not at all)", seg, anchorRow, cl.From.ID, cl.Tail.ID))
		default:
			start.closedChained += com.Rows
			if why := auditClosedDiffers(found, cl, com); why != "" {
				return brokenAt(0, fmt.Sprintf("closed segment %d changed after segment restart #%d (seal #%d): %s", seg, k+1, seq, why))
			}
		}
		genesisID, genesisHash = 0, ""
		n := found.Next
		switch {
		case n != nil && n.Matches:
			genesisID, genesisHash = n.ID, n.EntryHash
		case n != nil && n.Version4:
			return brokenAt(n.ID, fmt.Sprintf("audit event #%d, the genesis row of segment %d, does not match segment restart #%d (seal #%d): "+
				"its prev_hash, entry_hash or event type is not the one the record derives", n.ID, r.Segment, k+1, r.Seq))
		case anchorRow > cl.Tail.ID && (n == nil || n.ID >= anchorRow):
			// A sanctioned purge removed the genesis row.
		case n == nil:
			return brokenAt(0, fmt.Sprintf("the genesis row of segment %d is missing: no audit event follows #%d, the tail segment restart #%d (seal #%d) closed, "+
				"and no signed retention anchor proves it purged", r.Segment, cl.Tail.ID, k+1, r.Seq))
		default:
			return brokenAt(n.ID, fmt.Sprintf("audit event #%d follows #%d, the tail segment restart #%d (seal #%d) closed, but is not the genesis row of segment %d "+
				"(a row inserted between the tail and the genesis, or the genesis row was removed)", n.ID, cl.Tail.ID, k+1, r.Seq, r.Segment))
		}
		if k+1 < len(restarts) {
			next := restarts[k+1].Closed.From
			if genesisID != 0 && (next.ID != genesisID || next.Hash != n.PrevHash) {
				return brokenAt(next.ID, fmt.Sprintf("seal #%d closes segment %d from #%d, but its genesis row is #%d with the derived prev_hash of seal #%d",
					restarts[k+1].Seq, r.Segment, next.ID, genesisID, r.Seq))
			}
		}
	}
	start.genesisID, start.genesisHash = genesisID, genesisHash
	// Whole-segment purges: the anchor's count rose by at least the rows of
	// every closed segment purged since that segment's record.
	if anchor != nil {
		var since int64
		for k, r := range slices.Backward(restarts) {
			if !purged[k] {
				continue
			}
			com, _ := commitment(k + 1)
			since += com.Rows
			if got := anchor.PurgedEvents - r.Closed.PurgedBefore; got < since {
				return brokenAt(0, fmt.Sprintf("the signed retention anchor counts %d purged event(s) since segment restart #%d recorded %d, "+
					"but the closed segments purged since then held %d: the purge does not account for the rows of a whole closed segment",
					got, k+1, r.Closed.PurgedBefore, since))
			}
		}
	}
	return start, nil, nil
}

// auditClosedDiffers compares a closed segment as found with its commitment;
// "" when equal. State entries are not rows: the list's row entries must be
// the first breaks found, as many as fit after the state entries, and
// break_count the state entries plus every row break.
func auditClosedDiffers(f *storage.AuditClosedSegment, cl *auditClosedSeg, com auditReclosed) string {
	switch {
	case f.Rows != com.Rows:
		return fmt.Sprintf("it holds %d row(s), the record %d (rows inserted or deleted)", f.Rows, com.Rows)
	case f.TailID != cl.Tail.ID || f.TailEntryHash != cl.Tail.EntryHash:
		return fmt.Sprintf("its last row is #%d, the record names #%d with its entry_hash (rows deleted, or the tail rewritten)", f.TailID, cl.Tail.ID)
	case f.RowsDigest != com.RowsDigest:
		return "the canonical bytes of its rows no longer hash to the recorded rows_digest (a column of a row was edited)"
	}
	state := 0
	for _, b := range com.Breaks {
		if b.Kind == "state_discontinuity" {
			state++
		}
	}
	rowRec := com.Breaks[state:]
	want := min(len(f.Breaks), auditMaxRecordedBreaks-state)
	same := func(a auditSegBreak, b storage.AuditSegmentBreak) bool {
		return a.ID == b.ID && a.Kind == b.Kind && a.EntryHash == b.EntryHash && a.FromID == b.FromID && a.ThroughID == b.ThroughID && a.BeforeHash == b.BeforeHash
	}
	if len(rowRec) != want || !slices.EqualFunc(rowRec, f.Breaks[:want], same) {
		return "the breaks found are not the breaks the record lists"
	}
	if com.BreakCount != int64(state)+f.BreakCount {
		return fmt.Sprintf("%d break(s) found, the record counts %d", int64(state)+f.BreakCount, com.BreakCount)
	}
	return ""
}

// auditRestartText is the reported reason of a restarted chain.
func auditRestartText(recs []*auditSeal) string {
	var restarts, others int
	var parts []string
	for _, r := range recs {
		if !r.isRestart() {
			others++
			continue
		}
		restarts++
		parts = append(parts, fmt.Sprintf("seal #%d by %s, approved by %s: %s (%s)", r.Seq, r.Operator, r.Approver, r.lostRange(), r.Reason))
	}
	why := fmt.Sprintf("the audit chain was restarted: %d segment restart(s) (%s); every closed segment verifies byte for byte against its "+
		"segment restart record and the current segment %d walks cleanly from its genesis row", restarts, strings.Join(parts, "; "), restarts+1)
	if others > 0 {
		why += fmt.Sprintf("; %d accepted loss(es) or repair(s) are recorded as well", others)
	}
	return why + ". The chain was broken at least once and is never reported valid again (docs/adr-134-audit-segment-restart.md)"
}
