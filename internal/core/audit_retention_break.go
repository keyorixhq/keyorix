// audit_retention_break.go — a retention purge never erases a chain break
// (#5926, ADR-134 §10.1 rule 7).
//
// The retention anchor a purge signs names the first surviving row's stored
// prev_hash/entry_hash, and the walk starts from it. Without more, a purge
// that removes a changed, deleted or rewritten row also removes the only
// evidence of the change: the chain reads valid again. Worse, event_time is
// hashed, so a database writer who backdates recent rows breaks the chain
// only until the next routine purge deletes those rows as if they were due.
//
// So the purge, inside its transaction and under the audit-chain lock, walks
// the rows it is about to remove plus the first row it keeps (the link to the
// survivor). When that walk breaks inside the removed range, or at the
// survivor's link, the purge still runs (retention is a legal duty), but the
// anchor it signs carries the fact (v4 layout, storage.AuditPurgedBreak).
// Later purges carry it forward, key changes re-sign it, and while it is
// present no verifier reports the chain valid. The way out is a segment
// restart (ADR-134), not another purge.
package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// purgedBreakReason is the verdict text while an authenticated retention
// anchor carries a purged break (the offline verifier words it identically).
func purgedBreakReason(rowID uint, b storage.AuditPurgedBreak) string {
	return fmt.Sprintf("a retention purge removed rows of a broken audit chain (first broken #%d, %s break; %d purge(s)); "+
		"the signed retention anchor at #%d keeps the break, and the removed rows can no longer be re-verified (ADR-134 segment restart)",
		b.FirstBrokenID, b.Kind, b.Purges, rowID)
}

// applyPurgedBreak marks a valid verdict broken when the authenticated anchor
// it was walked from carries a purged break that is still in force (see
// purgedBreakInForce; closedTail is the newest restart record's closed tail,
// 0 without one). A verdict already broken keeps its own (more specific)
// reason.
func applyPurgedBreak(v *storage.AuditChainVerification, anchor *storage.AuditChainAnchor, closedTail uint) {
	if v == nil || !v.Valid || anchor == nil || !purgedBreakInForce(anchor.PurgedBreak, closedTail) {
		return
	}
	id := anchor.PurgedBreak.FirstBrokenID
	v.Valid, v.FirstBrokenID, v.LinkBroken = false, &id, false
	v.Reason = purgedBreakReason(anchor.RowID, *anchor.PurgedBreak)
}

// purgedBreakInForce is the one rule both verifiers apply to an
// authenticated anchor's purged break (#6099; the offline verifier's copy is
// auditverify.purgedBreakInForce): it is in force unless a segment restart
// took it up, which is when its first broken id is at or before the tail the
// newest restart record closed (closedTail, 0 without a restart). A break
// there was purged before that restart, which closed the chain from the
// first surviving row, or lies in a closed segment, which its record
// commits to; a purge on a restarted chain never records one there
// (planAuditPurge walks only the current segment, and the purge never
// removes a closed segment that does not verify). A break in the current
// segment stays in force until a later restart closes it.
func purgedBreakInForce(b *storage.AuditPurgedBreak, closedTail uint) bool {
	return b != nil && b.FirstBrokenID > closedTail
}

// purgeWalkSeals is the seal list the purge plan reads (set: its gaps and
// restart records; nil when untrusted) and the stored seal row it was read
// from (row). The seal readers go through
// c.storage, which on SQLite would wait for the connection the purge
// transaction holds, so the list is authenticated before the transaction
// opens and the transaction re-reads only the row (purgeWalkSealsMoved): a
// seal or restart accepted in between changes the row, and the purge starts
// over instead of walking with a list that lacks it (signing a purged break
// for a sealed gap or a restart's genesis row). An untrusted list steps over
// nothing.
type purgeWalkSeals struct {
	keyed   bool // false without a checkpoint key: nothing is walked
	set     *auditSealSet
	row     string
	present bool
}

// purgeWalkGaps loads the purge walk's seal list. The row is read before the
// list is authenticated, so a seal accepted between the two reads makes the
// transaction see a different row and retry, never a stale list pass.
func (c *KeyorixCore) purgeWalkGaps(ctx context.Context) (purgeWalkSeals, error) {
	if !c.AuditCheckpointsAvailable() {
		return purgeWalkSeals{}, nil
	}
	row, present, err := c.storage.GetSystemMetadata(ctx, auditSealsKey)
	if err != nil {
		return purgeWalkSeals{}, err
	}
	s := purgeWalkSeals{keyed: true, row: row, present: present}
	set, err := c.loadAuditSeals(ctx)
	if err != nil {
		return purgeWalkSeals{}, err
	}
	if set.problem == "" {
		s.set = set
	}
	return s, nil
}

// errPurgeWalkSealsMoved stops a purge transaction whose seal row changed
// after purgeWalkGaps read it; PurgeAuditLogs rolls back and starts over.
var errPurgeWalkSealsMoved = errors.New("the audit seal list changed while the purge was starting")

// purgeWalkSealsMoved re-reads the seal row through tx (under the lock the
// legal-hold check took) and reports errPurgeWalkSealsMoved when it is not
// the row s was authenticated from.
func purgeWalkSealsMoved(ctx context.Context, tx storage.Storage, s purgeWalkSeals) error {
	if !s.keyed {
		return nil
	}
	row, present, err := tx.GetSystemMetadata(ctx, auditSealsKey)
	if err != nil {
		return fmt.Errorf("failed to re-read the audit seals: %w", err)
	}
	if row != s.row || present != s.present {
		return errPurgeWalkSealsMoved
	}
	return nil
}

// walkPurgedPrefix walks, through tx, the chain from the previous
// authenticated anchor (prev) through at least the first row a purge with
// this cutoff keeps. It runs before the delete and under the same locks, so
// no append or other purge interleaves. nil without a signing key: no anchor
// is written then, so there is nothing to carry the result.
func (c *KeyorixCore) walkPurgedPrefix(ctx context.Context, tx storage.Storage, prev *storage.AuditChainAnchor, cutoff time.Time, gaps []sealedGap) (*storage.AuditChainVerification, error) {
	if !c.AuditCheckpointsAvailable() {
		return nil, nil
	}
	// Any row with event_time >= cutoff has an id at or above the first row
	// the purge keeps (DeleteAuditLogsBefore removes a contiguous id prefix),
	// so walking through it covers the removed rows and the survivor's link.
	// None: the purge may remove every row, so walk to the end.
	seg := storage.AuditChainSegment{Anchor: prev}
	keep, _, err := tx.GetAuditLogs(ctx, &storage.AuditFilter{StartTime: &cutoff, Ascending: true, PageSize: 1})
	if err != nil {
		return nil, err
	}
	if len(keep) > 0 {
		seg.ThroughID = keep[0].ID
	}
	return c.walkAuditChainGapsOn(ctx, tx, seg, gaps)
}

// nextPurgedBreak returns the purged break the anchor written after a purge
// carries: the previous anchor's, counted once more when this purge also
// removed broken rows, or a new one when walk broke before keep (the first
// row the purge kept) or at keep's link. nil when neither applies.
//
// A broken walk that names no row (rows put back in front of a sealed gap at
// the chain's start: sealedWalkBroken with no last good row) is recorded as a
// link break at the first row the walk started from, the previous anchor's
// row, or keep without one: the purge may remove what broke it, so it fails
// closed rather than record nothing.
func nextPurgedBreak(prev *storage.AuditChainAnchor, walk *storage.AuditChainVerification, keep uint) *storage.AuditPurgedBreak {
	var carried *storage.AuditPurgedBreak
	if prev != nil && prev.PurgedBreak != nil {
		b := *prev.PurgedBreak
		carried = &b
	}
	if walk == nil || walk.Valid {
		return carried
	}
	var id uint
	linkBroken := walk.LinkBroken
	if walk.FirstBrokenID != nil {
		id = *walk.FirstBrokenID
	}
	if id == 0 {
		id, linkBroken = keep, true
		if prev != nil && prev.RowID != 0 && prev.RowID < keep {
			id = prev.RowID
		}
	}
	if id > keep || (id == keep && !linkBroken) {
		return carried // the broken row survives the purge and still breaks the walk
	}
	if carried != nil {
		carried.Purges++
		return carried
	}
	kind := "row"
	if linkBroken {
		kind = "link"
	}
	return &storage.AuditPurgedBreak{FirstBrokenID: id, Kind: kind, Purges: 1}
}
