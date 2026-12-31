// audit_retention_restart.go — a retention purge on a restarted chain
// (ADR-134 §10.1 rules 1, 2 and 7; #6099).
//
// A closed segment is committed byte for byte by its restart record
// (rows_digest), so the purge removes it whole or not at all: a prefix that
// would end inside one is capped just before its first row, and the segment
// goes once its tail is past the cutoff (rule 1). A purge may pass the tail
// and the genesis row (rule 2). The walk that decides whether the anchor
// records a purged break (rule 7) reads the closed segments against their
// records and walks only the current segment: a break a closed segment's
// record lists is not a new break, and recording it made a restarted chain
// read BROKEN for good. While a closed segment or a genesis row does not
// verify, the purge removes none of them (nor anything before them), so
// the evidence stays where the walk reads it.
package core

import (
	"context"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// auditPurgePlan is what PurgeAuditLogs deletes and signs: the cutoff the
// delete uses (the requested one, or earlier when capped), the walk of the
// rows it removes, and why it stops short ("" when it does not).
type auditPurgePlan struct {
	cutoff   time.Time
	walk     *storage.AuditChainVerification
	capped   string
	restarts []*auditSeal
	prevRow  uint
}

// planAuditPurge plans a purge with cutoff through tx, under the locks the
// purge holds, from the previous authenticated anchor prev and the seal list
// set (nil when it is not available or does not authenticate: the purge then
// walks as on a chain without restarts, which fails closed).
func (c *KeyorixCore) planAuditPurge(ctx context.Context, tx storage.Storage, prev *storage.AuditChainAnchor, cutoff time.Time, set *auditSealSet) (*auditPurgePlan, error) {
	p := &auditPurgePlan{cutoff: cutoff}
	var gaps []sealedGap
	if set != nil {
		gaps, p.restarts = set.gaps(), set.restarts()
	}
	if !c.AuditCheckpointsAvailable() || len(p.restarts) == 0 {
		w, err := c.walkPurgedPrefix(ctx, tx, prev, cutoff, gaps)
		p.walk = w
		return p, err
	}
	if prev != nil {
		p.prevRow = prev.RowID
	}
	last := p.restarts[len(p.restarts)-1]
	start, broken, err := c.checkAuditSegments(ctx, tx, p.restarts, gaps, prev)
	if err != nil {
		return nil, err
	}
	dep := c.boundAuditDeploymentID()
	for _, r := range p.restarts {
		if broken == nil && dep != "" && r.DeploymentID != dep {
			// walkRestartedChain's check: a record replayed from another deployment.
			broken = &storage.AuditChainVerification{Reason: fmt.Sprintf("segment restart record seal #%d names another deployment", r.Seq)}
		}
	}
	if broken != nil {
		if p.prevRow <= last.Closed.Tail.ID+1 {
			// A closed segment or a genesis row is still there to read.
			p.capped = "the purge removed nothing: the closed segments of the restarted audit chain do not verify (" + broken.Reason +
				"), and a purge never removes the rows that show it"
			return p, p.capAt(ctx, tx, 1)
		}
		// Every closed segment and genesis row is purged: what breaks is in
		// the records, which a purge never removes. Walk the current segment.
		w, err := c.walkPurgedPrefix(ctx, tx, prev, cutoff, gaps)
		p.walk = w
		return p, err
	}
	keep, err := purgeKeepID(ctx, tx, cutoff)
	if err != nil {
		return nil, err
	}
	for k, r := range p.restarts {
		cl := r.Closed
		if cl.Tail.ID < p.prevRow || keep == 0 || keep > cl.Tail.ID {
			continue // purged earlier, or this purge removes it whole
		}
		if keep > cl.From.ID {
			p.capped = fmt.Sprintf("the purge stopped before audit event #%d: closed segment %d (#%d..#%d) is purged whole or not at all, once its tail row is past the cutoff",
				cl.From.ID, k+1, cl.From.ID, cl.Tail.ID)
			if err := p.capAt(ctx, tx, cl.From.ID); err != nil {
				return nil, err
			}
			if keep, err = purgeKeepID(ctx, tx, p.cutoff); err != nil {
				return nil, err
			}
		}
		break
	}
	// The current segment: walked from its genesis row (or from prev, past a
	// purged genesis) through the first row kept, when the purge reaches it.
	cur := storage.AuditChainSegment{Anchor: prev, ThroughID: keep,
		Genesis: &storage.AuditChainGenesis{AfterTailID: last.Closed.Tail.ID, DeploymentID: last.DeploymentID, Segment: last.Segment, RecordDigest: last.digest()}}
	if start.genesisID != 0 {
		if keep != 0 && keep <= start.genesisID {
			return p, nil // no row of the current segment goes
		}
		cur.AfterID, cur.SeedHash, cur.Anchor = start.genesisID, start.genesisHash, nil
	}
	var curGaps []sealedGap
	for _, g := range gaps {
		if g.ResumeID > last.Closed.Tail.ID {
			curGaps = append(curGaps, g)
		}
	}
	p.walk, err = c.walkAuditChainGapsOn(ctx, tx, cur, curGaps)
	return p, err
}

// capAt lowers the plan's cutoff so the delete keeps every row from id on:
// DeleteAuditLogsBefore removes ids below the first row whose event_time is
// not before the cutoff, so the event_time of the first row at or after id
// is such a cutoff. Nothing at or after id: nothing to keep.
func (p *auditPurgePlan) capAt(ctx context.Context, tx storage.Storage, id uint) error {
	after := id - 1
	rows, _, err := tx.GetAuditLogs(ctx, &storage.AuditFilter{AfterID: &after, Ascending: true, PageSize: 1})
	if err != nil {
		return err
	}
	if len(rows) > 0 && rows[0].EventTime.Before(p.cutoff) {
		p.cutoff = rows[0].EventTime
	}
	return nil
}

// checkSurvivor refuses (the purge's transaction rolls back) a delete whose
// first surviving row lies inside a closed segment it did not remove whole:
// the cap above makes that impossible unless the rows changed under it.
func (p *auditPurgePlan) checkSurvivor(anchor *storage.AuditChainAnchor) error {
	if anchor == nil {
		return nil
	}
	for k, r := range p.restarts {
		cl := r.Closed
		if cl.Tail.ID >= p.prevRow && anchor.RowID > cl.From.ID && anchor.RowID <= cl.Tail.ID {
			return fmt.Errorf("refused: the purge would end inside closed segment %d (#%d..#%d, first survivor #%d); nothing was deleted",
				k+1, cl.From.ID, cl.Tail.ID, anchor.RowID)
		}
	}
	return nil
}

// purgeKeepID is the first row a purge with cutoff keeps (0: it removes
// every row): rows with an event_time at or after the cutoff all have an id
// at or above it (DeleteAuditLogsBefore removes a contiguous id prefix).
func purgeKeepID(ctx context.Context, tx storage.Storage, cutoff time.Time) (uint, error) {
	keep, _, err := tx.GetAuditLogs(ctx, &storage.AuditFilter{StartTime: &cutoff, Ascending: true, PageSize: 1})
	if err != nil || len(keep) == 0 {
		return 0, err
	}
	return keep[0].ID, nil
}
