// audit_chain_segment.go — the server's half of the segment-aware walk
// (ADR-134 §6.1): closed segments re-read and recommitted with every break
// enumerated, and the genesis row of a segment checked against the restart
// record that opens it. auditverify carries the independent offline copy
// (internal/auditverify/restart.go, enumerateBreaks);
// TestDifferential_RestartSeal holds the two to the same verdicts.
package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Kinds of a closed segment's break (the restart record's names).
const (
	auditBreakModified       = "modified"
	auditBreakLinkage        = "linkage"
	auditBreakMissing        = "missing"
	auditBreakNullColumn     = "null_column"
	auditBreakControlEvent   = "control_event"
	auditBreakUnknownVersion = "unknown_version"
)

// auditMaxRecordedBreaks is how many breaks a restart record lists.
const auditMaxRecordedBreaks = 1000

// auditGenesisEventType is the event type of a segment's genesis row.
const auditGenesisEventType = "system.audit_chain_restarted"

// auditNullBitsSQL is a bitmask of the text, event_time and impersonation
// columns that are NULL, bit i for auditCanonColumns[i]: the model reads such
// a NULL as its zero value, and the server never writes one.
var auditNullBitsSQL = func() string {
	var parts []string
	for i, c := range auditCanonColumns {
		switch c {
		case "event_type", "ip_address", "description", "event_time", "diff", "impersonation", "actor_type", "prev_hash", "entry_hash":
			parts = append(parts, "CASE WHEN "+c+" IS NULL THEN "+strconv.Itoa(1<<i)+" ELSE 0 END")
		}
	}
	return strings.Join(parts, " + ")
}()

// auditRowsWithNulls reads up to limit rows with ids in (afterID, throughID]
// in id order, each with its NULL-column mask.
func (ls *LocalStorage) auditRowsWithNulls(ctx context.Context, afterID, throughID uint, limit int) ([]*models.AuditEvent, []auditCanonNulls, error) {
	var batch []*models.AuditEvent
	if err := ls.db.WithContext(ctx).Where("id > ? AND id <= ?", afterID, throughID).Order("id ASC").Limit(limit).Find(&batch).Error; err != nil {
		return nil, nil, err
	}
	if len(batch) == 0 {
		return nil, nil, nil
	}
	var masks []struct {
		ID    uint
		Nulls int64
	}
	if err := ls.db.WithContext(ctx).Model(&models.AuditEvent{}).Select("id, "+auditNullBitsSQL+" AS nulls").
		Where("id >= ? AND id <= ?", batch[0].ID, batch[len(batch)-1].ID).Scan(&masks).Error; err != nil {
		return nil, nil, err
	}
	byID := make(map[uint]auditCanonNulls, len(masks))
	for _, m := range masks {
		byID[m.ID] = auditCanonNulls(m.Nulls) // #nosec G115 -- a sum of at most 19 distinct bits
	}
	nulls := make([]auditCanonNulls, len(batch))
	for i, e := range batch {
		nulls[i] = byID[e.ID]
	}
	return batch, nulls, nil
}

// auditGenesisMatches reports whether e is exactly the genesis row g names:
// version 4, the derived prev_hash, the genesis event type, no NULL column
// and the version 4 entry hash.
func auditGenesisMatches(e *models.AuditEvent, nulls auditCanonNulls, g storage.AuditChainGenesis) bool {
	prev := auditGenesisPrevHash(g.DeploymentID, g.Segment, g.RecordDigest)
	return e.HashVersion != nil && *e.HashVersion == auditHashVersionGenesis && e.PrevHash == prev && e.EventType == auditGenesisEventType &&
		nulls == 0 && e.EntryHash != "" && e.EntryHash == computeAuditGenesisEntryHash(e, prev, g.Segment, g.RecordDigest)
}

// CommitAuditClosedSegment implements storage.Storage (see its doc). The break
// classification, one per row, first match: null_column, unknown_version (a
// version 4 row anywhere but at the segment's own genesis included), missing
// or linkage (prev_hash does not link, with or without skipped ids, unless a
// sealed gap links exactly there), control_event or modified (the row does not
// recompute). After a break the walk goes on from the row's stored
// entry_hash; leading unchained legacy rows are not breaks.
func (ls *LocalStorage) CommitAuditClosedSegment(ctx context.Context, q storage.AuditClosedSegmentQuery) (*storage.AuditClosedSegment, error) {
	out := &storage.AuditClosedSegment{}
	d := newAuditRowsDigest()
	prevHash := q.FromHash
	versions := newAuditHashVersionWalk(nil)
	started, skipLink := false, false
	var lastID uint
	add := func(b storage.AuditSegmentBreak) {
		out.BreakCount++
		if len(out.Breaks) < auditMaxRecordedBreaks {
			out.Breaks = append(out.Breaks, b)
		}
	}
	after := q.FromID - 1
	for after < q.TailID {
		batch, nulls, err := ls.auditRowsWithNulls(ctx, after, q.TailID, auditChainVerifyBatch)
		if err != nil {
			return nil, err
		}
		for i, e := range batch {
			after = e.ID
			d.add(e, nulls[i])
			out.Rows++
			out.TailID, out.TailEntryHash = e.ID, e.EntryHash
			link := lastID
			lastID = e.ID
			if q.Own != nil && link == 0 {
				// The segment's own genesis row.
				started, versions.versioned, prevHash = true, true, e.EntryHash
				if e.ID != q.FromID || e.PrevHash != q.FromHash || e.HashVersion == nil || *e.HashVersion != auditHashVersionGenesis ||
					e.EntryHash != computeAuditGenesisEntryHash(e, q.FromHash, q.Own.Segment, q.Own.RecordDigest) {
					add(storage.AuditSegmentBreak{ID: e.ID, Kind: auditBreakUnknownVersion, EntryHash: e.EntryHash})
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
			case e.EntryHash == "" || nulls[i] != 0:
				add(storage.AuditSegmentBreak{ID: e.ID, Kind: auditBreakNullColumn, EntryHash: e.EntryHash})
				skipLink = e.EntryHash == ""
			case versions.check(e) != "":
				add(storage.AuditSegmentBreak{ID: e.ID, Kind: auditBreakUnknownVersion, EntryHash: e.EntryHash})
			case !skip && e.PrevHash != prevHash && !auditSealedGapLinks(q.Gaps, link, prevHash, e):
				if link != 0 && e.ID > link+1 {
					add(storage.AuditSegmentBreak{ID: e.ID, Kind: auditBreakMissing, EntryHash: e.EntryHash, FromID: link + 1, ThroughID: e.ID - 1, BeforeHash: prevHash})
				} else {
					add(storage.AuditSegmentBreak{ID: e.ID, Kind: auditBreakLinkage, EntryHash: e.EntryHash})
				}
			case computeAuditEntryHash(e, e.PrevHash) != e.EntryHash &&
				(e.HashVersion != nil || ComputeAuditEntryHashPre1452(e, e.PrevHash) != e.EntryHash):
				kind := auditBreakModified
				if strings.HasPrefix(e.EventType, "system.audit_") {
					kind = auditBreakControlEvent
				}
				add(storage.AuditSegmentBreak{ID: e.ID, Kind: kind, EntryHash: e.EntryHash})
			}
			prevHash = e.EntryHash
		}
		if len(batch) < auditChainVerifyBatch {
			break
		}
	}
	out.RowsDigest = d.sum()

	next, nulls, err := ls.auditRowsWithNulls(ctx, q.TailID, ^uint(0)>>1, 1)
	if err != nil {
		return nil, err
	}
	if len(next) == 1 {
		e := next[0]
		out.Next = &storage.AuditGenesisRow{ID: e.ID, PrevHash: e.PrevHash, EntryHash: e.EntryHash,
			Version4: e.HashVersion != nil && *e.HashVersion == auditHashVersionGenesis, Matches: auditGenesisMatches(e, nulls[0], q.Next)}
	}
	return out, nil
}

// auditSealedGapLinks reports whether e resumes a sealed gap exactly where the
// walk stands: after row lastID with hash prevHash, at e with the recorded hash.
func auditSealedGapLinks(gaps []storage.AuditSegmentGap, lastID uint, prevHash string, e *models.AuditEvent) bool {
	for _, g := range gaps {
		if g.ResumeID == e.ID && g.LastGoodID == lastID && g.LastGoodHash == prevHash && g.ResumeHash == e.EntryHash {
			return true
		}
	}
	return false
}

// pinAuditGenesisSeed checks seg's seed when it is a version 4 row and seg
// names a genesis: the seed must be the lowest id after the closed tail and
// exactly the genesis the record names. ok reports that the seed is that
// genesis; broke a failure recorded on result.
func (ls *LocalStorage) pinAuditGenesisSeed(ctx context.Context, seg storage.AuditChainSegment, seed *models.AuditEvent, result *storage.AuditChainVerification) (ok, broke bool, err error) {
	if seg.Genesis == nil || seed.HashVersion == nil || *seed.HashVersion != auditHashVersionGenesis {
		return false, false, nil
	}
	rows, nulls, err := ls.auditRowsWithNulls(ctx, seg.Genesis.AfterTailID, seg.AfterID, 1)
	if err != nil {
		return false, false, err
	}
	if len(rows) != 1 || rows[0].ID != seg.AfterID || !auditGenesisMatches(rows[0], nulls[0], *seg.Genesis) {
		brokenChain(result, seg.AfterID, fmt.Sprintf("audit event #%d is a version 4 row but not the genesis row the newest segment restart record "+
			"opens (the lowest id after its closed tail, with the derived prev_hash and entry_hash)", seg.AfterID))
		return false, true, nil
	}
	return true, false, nil
}
