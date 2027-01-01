package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// minRetentionDays is the minimum allowed retention window for a purge.
// Enforced to prevent accidental mass-deletion of recent audit events.
const minRetentionDays = 7

// purgeWalkSealAttempts bounds how often a purge starts over because the seal
// list or the deployment binding changed under it (errPurgeWalkSealsMoved,
// errPurgeDeploymentBound).
const purgeWalkSealAttempts = 3

// AuditLogRetentionConfig controls how old an audit event must be before it
// can be purged. RetentionDays of 0 means "keep forever" (no purge).
type AuditLogRetentionConfig struct {
	RetentionDays int  // 0 = no purge
	ActorID       uint // user who triggered the purge; 0 = system/scheduler
}

// PurgeAuditLogsResult summarises how many rows were deleted.
type PurgeAuditLogsResult struct {
	DeletedCount int64
	CutoffTime   time.Time
}

// PurgeAuditLogs deletes audit events older than cfg.RetentionDays days.
// Returns ErrInvalidAuditRetentionDays if RetentionDays < minRetentionDays (7).
// A minimum of 7 days is enforced to prevent accidental mass-deletion.
func (c *KeyorixCore) PurgeAuditLogs(ctx context.Context, cfg AuditLogRetentionConfig) (*PurgeAuditLogsResult, error) {
	if cfg.RetentionDays < minRetentionDays {
		return nil, fmt.Errorf("%w: retention_days must be at least %d (got %d)",
			ErrInvalidAuditRetentionDays, minRetentionDays, cfg.RetentionDays)
	}
	// #G21: the legal-hold check and the delete run inside ONE transaction — not
	// a plain re-check immediately before an otherwise-separate delete call. A
	// bare "check, then separately delete" still leaves a real (if narrow)
	// window for PlaceLegalHold to commit an INSERT in between the two calls,
	// which this closes for LocalStorage: SQLite's single-writer model means
	// the transaction below holds an exclusive write lock for its whole
	// duration, so a concurrent PlaceLegalHold's INSERT (also a write) cannot
	// interleave between the hold check and the delete — it either committed
	// before this transaction started (the check sees it and aborts) or blocks
	// until this transaction finishes.
	var cutoff time.Time
	var seals purgeWalkSeals
	var n int64
	var brk *storage.AuditPurgedBreak
	var capped string
	purge := func(tx storage.Storage) error {
		// AUDIT-OUTAGE-LEGALHOLD-1: on PostgreSQL the transaction above serializes
		// nothing, and DeleteAuditLogsBefore's audit-chain lock is taken after the
		// check (an owed placement does not take it at all), so a hold committed
		// between the check and the delete went unseen. PlaceLegalHold takes the same
		// lock before its insert: either it commits first and the read below sees the
		// hold, or it waits until this purge has committed.
		if err := refuseUnderLegalHoldInTx(ctx, tx); err != nil {
			return err
		}
		// The legal-hold lock is shared among the deleters, so it no longer
		// serialises two purges: without this key both read the same anchor below
		// and the second overwrites the cumulative purged count of the first.
		if err := lockNamedKeysInTxOn(ctx, tx, auditRetentionPurgeLockKey); err != nil {
			return err
		}
		// The walk below steps over the seal list read before this
		// transaction: it must still be the stored one (audit_retention_break.go).
		if err := purgeWalkSealsMoved(ctx, tx, seals); err != nil {
			return err
		}
		// FABLE-INFOSEC-HA-1 F2: the cutoff comes from the database's clock on
		// PostgreSQL (retention_clock.go), read in this transaction, so the
		// replica that serves the request cannot move it with its own clock.
		now, err := c.retentionNowFrom(ctx, tx)
		if err != nil {
			return err
		}
		cutoff = now.UTC().AddDate(0, 0, -cfg.RetentionDays)
		// #5926: walk what the purge removes before it is gone, so a break
		// in it survives in the anchor (audit_retention_break.go). Read
		// through tx, under auditRetentionPurgeLockKey.
		prev, err := c.loadAuditRetentionAnchorFrom(ctx, tx)
		if err != nil {
			return fmt.Errorf("failed to load the previous audit chain re-anchor: %w", err)
		}
		// #6099: on a restarted chain the purge removes a closed segment whole
		// or not at all and walks only the current segment
		// (audit_retention_restart.go); the cutoff may come back earlier.
		plan, err := c.planAuditPurge(ctx, tx, prev, cutoff, seals.set)
		if err != nil {
			return fmt.Errorf("failed to verify the audit rows the purge removes: %w", err)
		}
		walk := plan.walk
		capped = plan.capped
		// D2: the publication marker may be among the rows the purge
		// removes; its id is signed into the anchor, so an empty anchor
		// directory stays evidence after it is gone.
		pub := anchorPublicationSince(prev)
		if pub == 0 {
			if pub, err = auditAnchorMarkerIDIn(ctx, tx); err != nil {
				return fmt.Errorf("failed to look up the audit anchor publication marker: %w", err)
			}
		}
		var anchor *storage.AuditChainAnchor
		n, anchor, err = tx.DeleteAuditLogsBefore(ctx, plan.cutoff)
		if err != nil {
			return fmt.Errorf("failed to purge audit logs: %w", err)
		}
		if err := plan.checkSurvivor(anchor); err != nil {
			return err
		}
		// The purge reached into the chained (post-ADR-029) region: without a
		// signed re-anchor recording the new earliest surviving row, the hash
		// chain can never verify again (its prev_hash now points at a deleted
		// predecessor) — VerifyAuditChain would report the trail broken forever,
		// indistinguishable from real tampering. Persist it in the SAME
		// transaction as the delete so the two can never be observed apart (a
		// crash between them would otherwise leave a purge with no re-anchor).
		//
		// #3257: the anchor also carries the cumulative count of chained rows
		// removed by sanctioned purges (previous authenticated anchor's count +
		// this delete's), so a checkpoint certified before this purge still
		// verifies (chained + purged >= certified). Read through tx, after the
		// delete and under its lock, so no concurrent purge can interleave. A
		// previous anchor that does not authenticate contributes 0: the count can
		// only be under-stated, never inflated by an unauthenticated value.
		//
		// #4351: a purge that empties the table (or leaves only rows that start
		// at genesis) gets a restart anchor (genesis prev_hash, no entry_hash), so
		// that count is recorded too rather than lost with the last row.
		if anchor != nil {
			purged := anchorPurgedEvents(prev) + anchor.PurgedEvents
			brk = nextPurgedBreak(prev, walk, anchor.RowID)
			if err := c.purgeAnchorBindingMoved(ctx, tx); err != nil {
				return err
			}
			if err := c.persistAuditRetentionAnchor(ctx, tx, anchor.RowID, anchor.PrevHash, anchor.EntryHash, purged, brk, pub); err != nil {
				return fmt.Errorf("failed to persist audit chain re-anchor: %w", err)
			}
		}
		return nil
	}
	// A seal or restart accepted between the seal load and the transaction
	// (purgeWalkSealsMoved), or a deployment id another replica bound meanwhile
	// (purgeAnchorBindingMoved), rolls the attempt back whole; the purge starts
	// over with the new list and binding, and gives up without deleting
	// anything when they keep moving.
	for attempt := 1; ; attempt++ {
		if err := c.refuseWhileAuditRestartUnfinished(ctx, "audit log purge"); err != nil {
			return nil, err
		}
		if err := c.refuseWhileOlderReplicaLive(ctx, "audit log purge"); err != nil {
			return nil, err
		}
		var err error
		if seals, err = c.purgeWalkGaps(ctx); err != nil {
			return nil, fmt.Errorf("failed to load the audit seals: %w", err)
		}
		if c.auditPurgeHook != nil {
			c.auditPurgeHook("seals-loaded")
		}
		// A literal, not the bare name: the tx-closure guard cannot inspect a
		// closure passed by name (OPAQUE); purge itself is inspected as a
		// func(tx storage.Storage) literal.
		err = c.storage.WithTransaction(ctx, func(tx storage.Storage) error { return purge(tx) })
		if err == nil {
			break
		}
		if !errors.Is(err, errPurgeWalkSealsMoved) && !errors.Is(err, errPurgeDeploymentBound) || attempt == purgeWalkSealAttempts {
			return nil, err
		}
	}

	// AUD-004: attribute the purge to the triggering user when one is present,
	// so the audit trail records WHO initiated the retention action and with which
	// parameters — not just that it happened.
	var actor *uint
	if cfg.ActorID != 0 {
		a := cfg.ActorID
		actor = &a
	}
	desc := fmt.Sprintf("audit log retention purge: removed %d event(s) older than %d days (cutoff %s)",
		n, cfg.RetentionDays, cutoff.UTC().Format(time.RFC3339))
	if capped != "" {
		desc += "; " + capped
	}
	if brk != nil {
		desc += fmt.Sprintf("; rows of a broken audit chain were removed (first broken #%d): the signed retention anchor keeps the break and the chain does not verify",
			brk.FirstBrokenID)
	}
	c.writeAuditEventFull(ctx, "system.audit_purge", actor, nil, nil, "", desc)

	return &PurgeAuditLogsResult{DeletedCount: n, CutoffTime: cutoff}, nil
}

// nis2RetentionDays is the audit-log retention window NIS2 (and DORA) expect an
// operator to be able to demonstrate: 12 months.
const nis2RetentionDays = 365

// RetentionPolicyUnlimited is reported on every coverage response: Keyorix
// never purges, caps, or time-limits audit events — retention is bounded only
// by the operator's PostgreSQL.
const RetentionPolicyUnlimited = "unlimited"

// AuditRetentionCoverage describes how far back the audit trail demonstrably
// reaches. It turns the "we retain everything" claim into an auditable figure:
// an operator or buyer-security-review can read the oldest event and confirm
// the trail spans the NIS2-mandated 12 months.
type AuditRetentionCoverage struct {
	// RetentionPolicy is always "unlimited" — Keyorix applies no audit cap.
	RetentionPolicy string `json:"retention_policy"`
	// TotalEvents is the number of audit events currently stored.
	TotalEvents int64 `json:"total_events"`
	// OldestEvent / NewestEvent bound the trail. Nil when no events exist yet.
	OldestEvent *time.Time `json:"oldest_event"`
	NewestEvent *time.Time `json:"newest_event"`
	// CoverageDays is how far back the trail reaches from now (now − oldest),
	// i.e. the age of the earliest retained event. 0 when there are no events.
	CoverageDays int `json:"coverage_days"`
	// MeetsNIS2TwelveMonth is true once the trail's earliest event is at least
	// 12 months old, i.e. there is genuine 12-month history to inspect today.
	// A young deployment reads false without any retention deficiency — the
	// policy is still unlimited; there simply is not yet 12 months of history.
	MeetsNIS2TwelveMonth bool `json:"meets_nis2_12_month"`
}

// AuditRetentionCoverage reports the audit trail's retention coverage: total
// event count, the oldest/newest event, how many days back the trail reaches,
// and whether that demonstrably covers the NIS2 12-month window. Backs the
// compliance/retention inspector — see docs/compliance/AUDIT-LOG-PROVISIONS.md.
func (c *KeyorixCore) AuditRetentionCoverage(ctx context.Context) (*AuditRetentionCoverage, error) {
	stats, err := c.storage.AuditRetentionStats(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to compute audit retention coverage: %w", err)
	}

	cov := &AuditRetentionCoverage{
		RetentionPolicy: RetentionPolicyUnlimited,
		TotalEvents:     stats.TotalEvents,
		OldestEvent:     stats.Oldest,
		NewestEvent:     stats.Newest,
	}
	if stats.Oldest != nil {
		days := max(int(c.now().Sub(*stats.Oldest).Hours()/24), 0)
		cov.CoverageDays = days
		cov.MeetsNIS2TwelveMonth = days >= nis2RetentionDays
	}
	return cov, nil
}

// VerifyAuditChain re-walks the tamper-evidence hash chain (ADR-029) and reports
// whether the audit trail is intact. When a signing key is configured, it also
// verifies the live chain against the latest signed checkpoint — adding on-box
// detection of tail-truncation / genesis re-seed that the bare re-walk cannot
// catch. Backs GET /api/v1/audit/verify — see
// docs/adr-029-audit-log-tamper-evidence.md.
//
// The raw walk is seeded from the current retention anchor (if any and
// authenticated) rather than always requiring genesis, so a prior sanctioned
// retention purge (PurgeAuditLogs) does not permanently break verification of
// the surviving chain — see audit_retention_anchor.go.
func (c *KeyorixCore) VerifyAuditChain(ctx context.Context) (*storage.AuditChainVerification, error) {
	anchor, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load audit chain re-anchor: %w", err)
	}
	// Sealed gaps (accepted losses, audit_seal.go) are stepped over at the
	// exact rows their records name.
	v, err := c.walkAuditChainRacingPurge(ctx, storage.AuditChainSegment{Anchor: anchor})
	if err != nil {
		return nil, fmt.Errorf("failed to verify audit chain: %w", err)
	}
	if v.Reanchored != nil {
		anchor = v.Reanchored
	}
	if err := c.checkRestartAnchorBoundary(ctx, v, anchor); err != nil {
		return nil, fmt.Errorf("failed to verify audit chain: %w", err)
	}
	c.readAuditAnchorDir(ctx) // ADR-127 §5.3: raises the watermark enforceAuditCheckpoint compares against
	if err := c.enforceAuditCheckpoint(ctx, v, anchor); err != nil {
		return nil, fmt.Errorf("failed to verify audit checkpoint: %w", err)
	}
	if err := c.enforceAuditAnchor(ctx, v, anchor); err != nil {
		return nil, fmt.Errorf("failed to verify the published audit anchor: %w", err)
	}
	return v, nil
}

// isRestartAnchor reports whether a is a restart anchor: written by a purge that
// removed every chained row before the survivors (or every row), after which
// the chain starts again at genesis. It has no entry_hash (#4351); every other
// anchor names its surviving row's.
func isRestartAnchor(a *storage.AuditChainAnchor) bool {
	return a != nil && a.EntryHash == ""
}

// checkRestartAnchorBoundary marks v broken when an authenticated restart
// anchor is in force but a row with an id below its RowID exists. The anchor
// says the purge removed every row before RowID, so such a row was put back,
// or the anchor was copied from another chain signed under the same key. A
// chain the walk already found broken is left as it is.
func (c *KeyorixCore) checkRestartAnchorBoundary(ctx context.Context, v *storage.AuditChainVerification, anchor *storage.AuditChainAnchor) error {
	if !v.Valid || !isRestartAnchor(anchor) || anchor.RowID <= 1 {
		return nil
	}
	after, upTo := uint(0), anchor.RowID-1
	below, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{AfterID: &after, UpToID: &upTo, Ascending: true, PageSize: 1})
	if err != nil {
		return err
	}
	if len(below) == 0 {
		return nil
	}
	id := below[0].ID
	v.Valid = false
	v.FirstBrokenID = &id
	v.Reason = restartAnchorBoundaryReason(id, anchor.RowID)
	return nil
}

// restartAnchorBoundaryReason is the verdict text for checkRestartAnchorBoundary
// (the offline verifier words it identically).
func restartAnchorBoundaryReason(id, rowID uint) string {
	return fmt.Sprintf("audit event #%d is below #%d, the first id the signed retention anchor says survived a purge "+
		"that removed every earlier row (rows put back, or the anchor belongs to another chain)", id, rowID)
}

// errPurgeDeploymentBound stops a purge transaction whose process is not bound
// to the deployment id the database holds now: another replica's mint
// (BindAuditDeployment) committed after this process last adopted the id.
// PurgeAuditLogs rolls back and starts over; the next attempt's seal load
// adopts the id, so the anchor is signed bound.
var errPurgeDeploymentBound = errors.New("the audit trail was bound to a deployment id while the purge was starting")

// purgeAnchorBindingMoved is the compare-and-set of a purge's retention anchor
// against the bound state (AUDIT-PURGE-ANCHOR-CAS-1). It re-reads the
// audit_deployment_id row through tx and reports errPurgeDeploymentBound when
// the row names another id than the one this process signs under.
//
// The caller runs it after DeleteAuditLogsBefore, so the row is read under
// the lock a mint's marker append takes (PostgreSQL's audit-chain lock;
// SQLite's write lock, held from BEGIN IMMEDIATE): a mint either committed
// before this read and is seen, or commits after this purge and then finds
// the anchor moved and binds again over it (errAuditDeploymentAnchorMoved).
// Without the check an unbound replica overwrote the minting replica's v3
// anchor with an unbound one after the marker, and the trail read BROKEN
// until the next re-sign.
//
// A missing row never refuses: a bound process with no row is the offline
// verifier's finding, as in adoptAuditDeploymentID.
func (c *KeyorixCore) purgeAnchorBindingMoved(ctx context.Context, tx storage.Storage) error {
	if !c.AuditCheckpointsAvailable() {
		return nil // no anchor is signed
	}
	row, found, err := tx.GetSystemMetadata(ctx, auditDeploymentIDKey)
	if err != nil {
		return fmt.Errorf("failed to re-read the audit deployment id: %w", err)
	}
	c.auditSealMu.Lock()
	bound := c.auditDeploymentID
	c.auditSealMu.Unlock()
	if found && row != bound {
		return errPurgeDeploymentBound
	}
	return nil
}
