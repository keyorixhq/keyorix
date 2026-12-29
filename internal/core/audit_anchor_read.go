package core

import (
	"context"
	"fmt"
	"log"
	"sort"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The online read of published anchors (ADR-127 §5.3, §5.4). At start
// (SeedAuditWatermark) and at the start of every full verification
// (VerifyAuditChain) the server reads audit.anchor_publication.dir and raises
// the in-memory watermark to the newest anchor that authenticates under the
// current key and seal list. A database restored to an older, self-consistent
// copy while no server ran then reads as truncated below the certified
// high-water mark: the incremental tail check, the full walk and the next
// checkpoint write all compare against max(stored mark, watermark)
// (auditHighWaterFloor). A full verification also checks the anchor's head
// row, which catches a rolled-back trail that was written past the anchor's
// count again (the ids are reused, so the count alone would pass).

// auditAnchorPublicationMarkerEvent is the audit event the first start with
// publication on writes (ADR-127 A1.4). From then on an empty directory is
// evidence, not a fresh install.
const auditAnchorPublicationMarkerEvent = "system.audit_anchor_publication_enabled"

// auditAnchorSeals is the number of seal records (a prefix of recs) under
// whose binding a, signed with the current key, authenticates: len(recs) for
// an anchor of this trail as it is, fewer for one exported before a later
// accepted loss, -1 when it authenticates under no seal list the database
// holds or is not signed with the current key version. An anchor of another
// deployment (#5291) is -1 too; one from before the binding (no id) still
// authenticates under its own form.
func (c *KeyorixCore) auditAnchorSeals(a *ports.AuditAnchor, recs []*auditSeal) int {
	if a == nil || a.KeyVersion != c.auditCkptKeyVersion {
		return -1
	}
	cp := &models.AuditCheckpoint{ChainedEvents: a.ChainedEvents, HeadID: a.HeadID, HeadHash: a.HeadHash, KeyVersion: a.KeyVersion}
	for k := len(recs); k >= 0; k-- {
		b, ours := c.anchorSealBindingOf(recs[:k], a.DeploymentID)
		if !ours {
			return -1
		}
		if c.checkpointSigMatchesUnder(cp, b, a.Signature) {
			return k
		}
	}
	return -1
}

// auditAnchorNewer orders anchors the way auditverify.HighWaterOrder does
// (more seals first, then the count), for anchors that all authenticate
// under the full seal list: by certified count, then head id.
func auditAnchorNewer(a, b *ports.AuditAnchor) bool {
	if a.ChainedEvents != b.ChainedEvents {
		return a.ChainedEvents > b.ChainedEvents
	}
	return a.HeadID > b.HeadID
}

// AuditAnchorPublicationMarkerEvent is the marker's event type, for the admin
// commands that read the configured directory offline (ADR-129 §5.6).
const AuditAnchorPublicationMarkerEvent = auditAnchorPublicationMarkerEvent

// AuditAnchorPublicationMarkerID is the id of the publication marker event,
// 0 for none (offline admin commands: an empty configured directory is
// evidence once publication has been on): the marker in the trail, or the one
// a retention purge signed into the retention anchor (auditPublicationSince).
func (c *KeyorixCore) AuditAnchorPublicationMarkerID(ctx context.Context) (uint, error) {
	return c.auditPublicationSince(ctx)
}

// auditPublicationSince is the publication fact (D2 of FABLE-INFOSEC-AUDIT-1):
// the marker event's id while the trail holds it, else the marker id the
// authenticated retention anchor carries (a purge removed the row and signed
// its id in), else 0.
func (c *KeyorixCore) auditPublicationSince(ctx context.Context) (uint, error) {
	id, err := c.auditAnchorMarkerID(ctx)
	if err != nil || id != 0 {
		return id, err
	}
	retention, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return 0, err
	}
	return anchorPublicationSince(retention), nil
}

// auditAnchorMarkerID is the id of a marker event in the trail, 0 for none.
func (c *KeyorixCore) auditAnchorMarkerID(ctx context.Context) (uint, error) {
	return auditAnchorMarkerIDIn(ctx, c.storage)
}

// auditAnchorMarkerIDIn is auditAnchorMarkerID reading through st (the
// purge's transaction).
func auditAnchorMarkerIDIn(ctx context.Context, st storage.Storage) (uint, error) {
	ev := auditAnchorPublicationMarkerEvent
	evs, _, err := st.GetAuditLogs(ctx, &storage.AuditFilter{Action: &ev, PageSize: 1, Count: storage.AuditCountNone})
	if err != nil || len(evs) == 0 {
		return 0, err
	}
	return evs[0].ID, nil
}

// readAuditAnchorDir reads the directory, keeps the newest authenticated
// anchor this process has seen (it never goes down: files removed while the
// server runs do not lower it) and raises the watermark to it. What it could
// not prove is kept for the reports (applyAuditAnchorToReport):
//   - the directory cannot be read now: not_proven (at start a missing or
//     unreadable directory has already refused the start, server wiring);
//   - files exist but none authenticates: BROKEN once publication has been
//     on (B4 of FABLE-INFOSEC-AUDIT-1, like an emptied directory), unless one
//     authenticates under a prefix of the seal list, the seal record is
//     untrusted, or one is signed under the key version the completed key
//     transition to the current key replaced while no anchor under the
//     current key has been recorded since (the window before the newest
//     checkpoint is re-published, auditAnchorRepublished): not_proven, as
//     when publication was never on;
//   - the directory has no anchor while publication has been on (the trail
//     holds the marker event, or the signed retention anchor carries its id
//     after a purge removed it): BROKEN (the anchors were removed, or the
//     wrong directory is mounted);
//   - a file claims the current key version but authenticates under none of
//     the seal lists the database holds (none, the first record, ..., all of
//     them): BROKEN, whatever else the directory holds. The database, seal
//     record included, was rolled back past an accepted loss the anchor was
//     published under, or the file was altered; the export carries no
//     binding, so the two cannot be told apart (the rule accept-loss applies,
//     auditLossDirAnchors). Anchors from before a later seal authenticate
//     under a prefix of the list: they are evidence of nothing here (the loss
//     lowered the count), so they neither raise the watermark nor have their
//     head row checked;
//   - the newest file under another key version names a head row the
//     database lacks or holds with another hash: not_proven, even next to an
//     authentic anchor (auditForeignAnchorAhead). Files under another key
//     version that agree with the trail are evidence of nothing.
func (c *KeyorixCore) readAuditAnchorDir(ctx context.Context) {
	ap := c.auditAnchors
	if ap == nil || !c.AuditCheckpointsAvailable() {
		return
	}
	files, err := ap.pub.ReadAuditAnchors(ctx)
	// The seal list this database holds now, not the one an earlier read in
	// this process saw: StartAuditAnchorPublication runs before any
	// verification has loaded it.
	seals, serr := c.loadAuditSeals(ctx)
	var (
		newest     *ports.AuditAnchor
		newestPath string
		authentic  []ports.AuditAnchorFile
		unheld     []string
		preSeal    int
		foreign    = map[string]ports.AuditAnchorFile{}
	)
	for _, f := range files {
		if err != nil || serr != nil {
			break
		}
		if f.Anchor == nil {
			continue
		}
		if kid := f.Anchor.KeyVersion; kid != c.auditCkptKeyVersion {
			if g, seen := foreign[kid]; !seen || f.Anchor.HeadID > g.Anchor.HeadID {
				foreign[kid] = f
			}
			continue
		}
		switch k := c.auditAnchorSeals(f.Anchor, seals.recs); {
		case seals.problem != "":
			// An untrusted seal record binds nothing (it is reported on
			// its own); no anchor authenticates and none is evidence.
			continue
		case k < 0:
			unheld = append(unheld, f.Path)
			continue
		case k < len(seals.recs):
			preSeal++
			continue
		}
		authentic = append(authentic, f)
		if newest == nil || auditAnchorNewer(f.Anchor, newest) {
			newest, newestPath = f.Anchor, f.Path
		}
	}
	marker, merr := uint(0), error(nil)
	if err == nil && serr == nil && newest == nil {
		marker, merr = c.auditPublicationSince(ctx)
	}
	replaced, terr := "", error(nil)
	if marker != 0 && newest == nil && len(foreign) > 0 {
		replaced, terr = c.auditReplacedKeyVersion(ctx, foreign)
	}
	// B4: the files are evidence of this deployment only when one of them
	// authenticates (under a seal list prefix too: an anchor from before an
	// accepted loss), or sits under the key the completed transition to the
	// current key replaced (not re-published yet). Junk never excuses.
	noOwnAnchor := len(files) > 0 && newest == nil && preSeal == 0 && seals.problem == "" && replaced == "" && terr == nil
	ahead, aerr := "", error(nil)
	if err == nil && serr == nil {
		ahead, aerr = c.auditForeignAnchorAhead(ctx, foreign, seals.recs)
	}

	ap.mu.Lock()
	ap.readProblem, ap.broken, ap.rolledBack = "", "", ""
	if err == nil && serr == nil {
		ap.authentic = authentic
	}
	switch {
	case err != nil:
		ap.readProblem = fmt.Sprintf("the anchor directory %s cannot be read (%v): a rollback of the whole trail would not be detected", ap.pub.Dir(), err)
	case serr != nil:
		ap.readProblem = fmt.Sprintf("the audit seal record could not be read (%v), so the anchors in %s were not checked: a rollback of the whole trail would not be detected", serr, ap.pub.Dir())
	case len(unheld) > 0:
		ap.broken = fmt.Sprintf("anchor %s is signed under the current checkpoint key and a seal list this database does not hold (%d seal(s)): the trail was rolled back past an accepted loss, or the file was altered",
			unheld[0], len(seals.recs))
		if len(unheld) > 1 {
			ap.broken += fmt.Sprintf(" (%d such files)", len(unheld))
		}
		ap.rolledBack = ap.broken
	case noOwnAnchor && marker != 0:
		ap.broken = fmt.Sprintf("none of the %d files in the anchor directory %s authenticates under the current checkpoint key and seal list, but anchor publication has been on since audit event #%d (%s): this deployment's anchors were removed or replaced, or the wrong directory is mounted, and a rollback of the whole trail cannot be ruled out",
			len(files), ap.pub.Dir(), marker, auditAnchorPublicationMarkerEvent)
	case aerr != nil:
		ap.readProblem = fmt.Sprintf("the anchors in %s under earlier key versions could not be checked against the audit trail (%v): a rollback across a key change would not be detected", ap.pub.Dir(), aerr)
	case ahead != "":
		ap.readProblem = ahead
	case newest != nil:
	case len(files) > 0:
		ap.readProblem = fmt.Sprintf("none of the %d anchor files in %s authenticates under the current checkpoint key and seal list", len(files), ap.pub.Dir())
		switch {
		case merr != nil:
			ap.readProblem += fmt.Sprintf(", and the audit trail could not be searched for %s (%v)", auditAnchorPublicationMarkerEvent, merr)
		case terr != nil:
			ap.readProblem += fmt.Sprintf(", and the audit key transition record could not be read (%v)", terr)
		case replaced != "":
			ap.readProblem += fmt.Sprintf(": they are signed under the key version %q the completed key transition replaced, and the newest checkpoint is not yet published under %q",
				replaced, c.auditCkptKeyVersion)
		}
	case merr != nil:
		ap.readProblem = fmt.Sprintf("the anchor directory %s is empty and the audit trail could not be searched for %s (%v)", ap.pub.Dir(), auditAnchorPublicationMarkerEvent, merr)
	case marker != 0:
		ap.broken = fmt.Sprintf("the anchor directory %s holds no anchor, but anchor publication has been on since audit event #%d (%s): the anchors were removed or the wrong directory is mounted, and a rollback of the whole trail cannot be ruled out",
			ap.pub.Dir(), marker, auditAnchorPublicationMarkerEvent)
	}
	if ap.broken != "" {
		log.Printf("SECURITY: audit anchor: %s", ap.broken)
	} else if ap.readProblem != "" {
		log.Printf("audit anchor: %s", ap.readProblem)
	}
	if newest != nil && (ap.newest == nil || auditAnchorNewer(newest, ap.newest)) {
		ap.newest, ap.newestPath = newest, newestPath
	}
	keep := ap.newest
	ap.mu.Unlock()
	// Outside ap.mu: auditWatermarkMu has no place after it in lockOrderTable.
	if keep != nil {
		c.bumpWatermark(keep.ChainedEvents)
	}
}

// auditAnchorCheckpointRefusal refuses a checkpoint over a trail an anchor
// proves was rolled back past a seal (readAuditAnchorDir): signing its head
// would certify the rolled-back trail in the database's own checkpoint and
// high-water mark. Callers hold WithAuditCheckpointLock.
func (c *KeyorixCore) auditAnchorCheckpointRefusal() error {
	ap := c.auditAnchors
	if ap == nil {
		return nil
	}
	ap.mu.Lock()
	reason := ap.rolledBack
	ap.mu.Unlock()
	if reason == "" {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrAuditCheckpointRefused, reason)
}

// enforceAuditAnchor adds the anchors' verdict to a full walk: BROKEN when
// the directory is empty behind the marker, or when a head row an anchor
// certified exists with another hash (rewritten), or is gone without a signed
// retention purge past it (truncated). Every authenticated anchor is checked,
// not only the newest: a trail rolled back, written past the anchor's count
// again and checkpointed has a newer anchor of its own, and only the older
// ones still name the rows it rewrote. The count itself is enforced by the
// watermark readAuditAnchorDir raised (enforceAuditHighWater).
func (c *KeyorixCore) enforceAuditAnchor(ctx context.Context, v *storage.AuditChainVerification, retention *storage.AuditChainAnchor) error {
	ap := c.auditAnchors
	if ap == nil {
		return nil
	}
	ap.mu.Lock()
	broken := ap.broken
	anchors := append([]ports.AuditAnchorFile{{Path: ap.newestPath, Anchor: ap.newest}}, ap.authentic...)
	ap.mu.Unlock()
	if broken != "" {
		c.failCheckpoint(v, nil, broken)
		return nil
	}
	checked := map[uint]bool{}
	for _, f := range anchors {
		a := f.Anchor
		if a == nil || a.HeadID == 0 || checked[a.HeadID] {
			continue
		}
		checked[a.HeadID] = true
		hash, found, err := c.storage.AuditEntryHashByID(ctx, a.HeadID)
		if err != nil {
			return err
		}
		switch {
		case found && hash == a.HeadHash:
		case found:
			id := a.HeadID
			c.failCheckpoint(v, &id, fmt.Sprintf("audit event #%d hash differs from the published anchor %s (certified head was rewritten): the trail was rolled back and written again", a.HeadID, f.Path))
			return nil
		case retention != nil && a.HeadID < retention.RowID:
			// Removed by a signed retention purge.
		default:
			c.failCheckpoint(v, nil, fmt.Sprintf("audit event #%d, the head certified by the published anchor %s, is missing: the trail was rolled back or truncated", a.HeadID, f.Path))
			return nil
		}
	}
	return nil
}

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
// it and no anchor under the current key has been published since that
// transition (auditAnchorRepublished), else "". The transition record
// authenticates under the current key; the file's key version does not (it
// is only a name in the file), so a planted file under that name turns B4's
// BROKEN into not_proven, and only inside that window: once the first anchor
// under the new key is recorded, the exception is gone for good.
func (c *KeyorixCore) auditReplacedKeyVersion(ctx context.Context, foreign map[string]ports.AuditAnchorFile) (string, error) {
	tr, err := c.activeAuditKeyTransition(ctx)
	if err != nil || tr == nil {
		return "", err
	}
	if _, ok := foreign[tr.OldKID]; !ok {
		return "", nil
	}
	if done, err := c.auditAnchorRepublished(ctx, tr); err != nil || done {
		return "", err
	}
	return tr.OldKID, nil
}
