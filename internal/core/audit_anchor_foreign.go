package core

import (
	"context"
	"fmt"
	"sort"

	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// Anchors under another key version (D1 of FABLE-INFOSEC-AUDIT-1, ADR-127
// §5.4 note of 2026-12-26). This process holds only the current checkpoint
// key, so a file signed under an earlier key version cannot be authenticated
// and never raises the watermark. It is still checked against the database:
// when the head row it names is missing (and no signed retention purge or
// accepted loss explains that) or carries another hash, the anchor certifies
// more than the database holds. The trail may have been rolled back across a
// key change, so the verdict is not_proven, never valid. It is not BROKEN:
// the file does not authenticate, and anyone who can write into the directory
// could have planted it.

// auditForeignAnchorAhead returns, for the newest anchor per foreign key
// version (by head id), the first that certifies more than the database: its
// reason, or "" when every one is consistent with the trail.
func (c *KeyorixCore) auditForeignAnchorAhead(ctx context.Context, foreign map[string]ports.AuditAnchorFile, recs []*auditSeal) (string, error) {
	if len(foreign) == 0 {
		return "", nil
	}
	kids := make([]string, 0, len(foreign))
	for kid := range foreign {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	retention, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return "", err
	}
	for _, kid := range kids {
		f := foreign[kid]
		a := f.Anchor
		hash, found, err := c.storage.AuditEntryHashByID(ctx, a.HeadID)
		if err != nil {
			return "", err
		}
		switch {
		case found && hash == a.HeadHash:
			continue
		case found:
			return fmt.Sprintf("anchor %s, signed under the earlier key version %q, names audit event #%d with another hash than the database holds: the trail may have been rolled back across a key change and written again",
				f.Path, kid, a.HeadID), nil
		case retention != nil && a.HeadID < retention.RowID, auditSealsExplainLoss(recs, a.HeadID):
			continue
		}
		return fmt.Sprintf("anchor %s, signed under the earlier key version %q, certifies audit event #%d, which the database does not hold: the trail may have been rolled back across a key change",
			f.Path, kid, a.HeadID), nil
	}
	return "", nil
}

// auditSealsExplainLoss reports whether an accepted loss in recs covers the
// missing row id: inside a sealed gap, or between a sealed truncation's
// surviving head and the certified head it lost.
func auditSealsExplainLoss(recs []*auditSeal, id uint) bool {
	for _, r := range recs {
		for _, g := range r.Gaps {
			if id > g.LastGoodID && id < g.ResumeID {
				return true
			}
		}
		if t := r.Truncation; t != nil && id > t.SurvivingHeadID && id <= t.CertifiedHeadID {
			return true
		}
	}
	return false
}

// auditReplacedKeyVersion returns the key version the completed key
// transition to the current key replaced when foreign holds an anchor under
// it, else "". The transition record authenticates under the current key; the
// file's key version does not (it is only a name in the file), so a planted
// file under that name turns B4's BROKEN into not_proven, never valid.
func (c *KeyorixCore) auditReplacedKeyVersion(ctx context.Context, foreign map[string]ports.AuditAnchorFile) (string, error) {
	tr, err := c.activeAuditKeyTransition(ctx)
	if err != nil || tr == nil {
		return "", err
	}
	if _, ok := foreign[tr.OldKID]; !ok {
		return "", nil
	}
	return tr.OldKID, nil
}
