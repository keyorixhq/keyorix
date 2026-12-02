// data_retention.go — per-record-type retention purge of compliance records
// (ISO 27001 A.5.33 / GDPR storage-limitation / DORA record-keeping).
//
// The ADR-032 purge (purge.go) ages out soft-deleted users/projects/secrets; the
// audit trail is append-only and never purged (ADR-029). This file covers the
// compliance records that otherwise accumulate forever — anomaly alerts, closed
// recertification campaigns, the break-glass register, and resolved access
// requests — deleting each past its own configurable window. Active/open/pending
// records are excluded at the storage layer, and the scheduler skips entirely
// while a legal hold is active, so nothing under hold is destroyed.
package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// RetentionPolicy is the resolved set of per-record-type retention windows, in
// days. A window of 0 disables retention for that type (records kept forever).
// It mirrors config.DataRetentionConfig but lives in core so the scheduler and the
// compliance posture can share it without core importing the config package. Set
// at startup via SetRetentionPolicy.
type RetentionPolicy struct {
	AnomalyAlertsDays int
	// AnomalyAlertsUnackedCeilingDays is a separate, more generous absolute-age
	// safety net for alerts that are NEVER acknowledged (#489) — see
	// config.DataRetentionConfig.AnomalyAlertsUnackedCeilingDays for the rationale.
	// It does not replace or shorten AnomalyAlertsDays, which still gates only
	// already-acknowledged alerts.
	AnomalyAlertsUnackedCeilingDays int
	ClosedAccessReviewsDays         int
	BreakGlassDays                  int
	ResolvedAccessRequestsDays      int
}

// Configured reports whether at least one retention window is active.
func (p RetentionPolicy) Configured() bool {
	return p.AnomalyAlertsDays > 0 || p.AnomalyAlertsUnackedCeilingDays > 0 ||
		p.ClosedAccessReviewsDays > 0 || p.BreakGlassDays > 0 ||
		p.ResolvedAccessRequestsDays > 0
}

// RetentionResult reports how many records each per-type retention purge removed.
// AccessReviewItems and AccessRequestApprovals are dependent rows cascaded with
// their parent (closed campaigns / resolved requests).
type RetentionResult struct {
	AnomalyAlerts          int64 `json:"anomaly_alerts"`
	ClosedAccessReviews    int64 `json:"closed_access_reviews"`
	AccessReviewItems      int64 `json:"access_review_items"`
	BreakGlass             int64 `json:"break_glass"`
	ResolvedAccessRequests int64 `json:"resolved_access_requests"`
	AccessRequestApprovals int64 `json:"access_request_approvals"`
}

// Total is the combined count of records removed across every type.
func (r RetentionResult) Total() int64 {
	return r.AnomalyAlerts + r.ClosedAccessReviews + r.AccessReviewItems +
		r.BreakGlass + r.ResolvedAccessRequests + r.AccessRequestApprovals
}

// SetRetentionPolicy records the configured per-type retention windows so the
// compliance posture can report them. The scheduler (main.go) drives the actual
// purge from config; this setter exists for the read-only posture view. The
// server calls it once at startup from keyorix.yaml (#160): an operator with
// filesystem+restart access who shortens a retention window otherwise leaves no
// audit trail of the CHANGE itself, only of the resulting purge counts — this
// records the configured windows every time they're applied, mirroring
// AuditLicenseState's startup-audit pattern.
func (c *KeyorixCore) SetRetentionPolicy(ctx context.Context, p RetentionPolicy) {
	// Builds its event before emitAudit's recover: a panic here is logged and
	// counted, never escapes (INV-CORE-audit-writer-recovers-own-build).
	defer besteffort.RunRecover("audit.SetRetentionPolicy")()
	c.retentionPolicy = p
	ok := true
	c.emitAudit(ctx, &models.AuditEvent{
		EventType: "data_retention.policy_configured",
		Description: fmt.Sprintf(
			"Data retention policy applied: anomaly_alerts=%dd anomaly_alerts_unacked_ceiling=%dd closed_access_reviews=%dd break_glass=%dd resolved_access_requests=%dd",
			p.AnomalyAlertsDays, p.AnomalyAlertsUnackedCeilingDays, p.ClosedAccessReviewsDays, p.BreakGlassDays, p.ResolvedAccessRequestsDays,
		),
		Success:   &ok,
		ActorType: ActorTypeSystem,
		EventTime: time.Now(),
	})
}

// RetentionPolicy returns the configured retention windows (zero value if unset).
func (c *KeyorixCore) RetentionPolicy() RetentionPolicy {
	return c.retentionPolicy
}

// PurgeExpiredComplianceRecords hard-deletes compliance records older than each
// type's retention window, computed from `now`. A type with a zero-day window is
// skipped (kept forever). Per-type errors are collected but do not abort the other
// types. When anything was removed it emits one system-actored
// `data.retention_purged` audit event with the per-type counts.
//
// #378: the scheduler also gates its own call on legal-hold status, but this function
// does not rely solely on that caller discipline (a doc-comment invariant checked only
// upstream is not self-enforcing) — it re-checks the hold itself below, immediately
// before any delete, so the invariant holds regardless of what future callers do.
func (c *KeyorixCore) PurgeExpiredComplianceRecords(ctx context.Context, now time.Time, policy RetentionPolicy) (*RetentionResult, error) {
	// Authoritative legal-hold re-check inside the locked purge (see PurgeExpiredSoftDeletes):
	// closes the TOCTOU where a hold placed after the scheduler's pre-lock check would not
	// stop the in-flight deletion of compliance records. Fails SAFE.
	if err := c.legalHoldGuard(ctx); err != nil {
		return &RetentionResult{}, err
	}
	// #4718: every delete and the data.retention_purged row run in ONE
	// transaction, the row last (withAuditedMutation, fail closed): a purge that
	// removed records commits with its row or not at all. Each type's delete runs
	// in its own nested transaction (a SAVEPOINT), so a failed type rolls back to
	// it and leaves the others and the transaction usable (on PostgreSQL a bare
	// failed statement would abort the whole transaction); it is recorded (the
	// first error is returned) and counts 0. A purge that removed nothing writes
	// no row and commits nothing (errNothingRemoved).
	var res *RetentionResult
	var firstErr error
	cutoff := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	txErr := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		res, firstErr = &RetentionResult{}, nil
		// The authoritative hold check, under this transaction (as in
		// PurgeExpiredSoftDeletes): the one above is an early refusal.
		hold, err := tx.GetActiveLegalHold(ctx)
		if err != nil {
			return fmt.Errorf("refusing to purge: could not confirm legal-hold status: %w", err)
		}
		if hold != nil {
			return fmt.Errorf("refusing to purge: a deployment-wide legal hold is active")
		}
		rec := func(err error) {
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if policy.AnomalyAlertsDays > 0 || policy.AnomalyAlertsUnackedCeilingDays > 0 {
			// Zero time.Time means "no bound" here — DeleteAnomalyAlertsBefore skips
			// whichever clause is passed the zero value, so a type left at 0 in the
			// policy is not silently treated as "purge everything before year 1".
			var ackBefore, unackCeiling time.Time
			if policy.AnomalyAlertsDays > 0 {
				ackBefore = cutoff(policy.AnomalyAlertsDays)
			}
			if policy.AnomalyAlertsUnackedCeilingDays > 0 {
				unackCeiling = cutoff(policy.AnomalyAlertsUnackedCeilingDays)
			}
			rec(tx.WithTransaction(ctx, func(st storage.Storage) error {
				n, err := st.DeleteAnomalyAlertsBefore(ctx, ackBefore, unackCeiling)
				if err == nil {
					res.AnomalyAlerts = n
				}
				return err
			}))
		}
		if policy.ClosedAccessReviewsDays > 0 {
			rec(tx.WithTransaction(ctx, func(st storage.Storage) error {
				camp, items, err := st.DeleteClosedAccessReviewsBefore(ctx, cutoff(policy.ClosedAccessReviewsDays))
				if err == nil {
					res.ClosedAccessReviews, res.AccessReviewItems = camp, items
				}
				return err
			}))
		}
		if policy.BreakGlassDays > 0 {
			rec(tx.WithTransaction(ctx, func(st storage.Storage) error {
				n, err := st.DeleteExpiredBreakGlassBefore(ctx, cutoff(policy.BreakGlassDays))
				if err == nil {
					res.BreakGlass = n
				}
				return err
			}))
		}
		if policy.ResolvedAccessRequestsDays > 0 {
			rec(tx.WithTransaction(ctx, func(st storage.Storage) error {
				reqs, appr, err := st.DeleteResolvedAccessRequestsBefore(ctx, cutoff(policy.ResolvedAccessRequestsDays))
				if err == nil {
					res.ResolvedAccessRequests, res.AccessRequestApprovals = reqs, appr
				}
				return err
			}))
		}
		if res.Total() == 0 {
			return errNothingRemoved
		}
		sysCtx := WithActorType(ctx, ActorTypeSystem)
		c.writeAuditEventFullOn(sysCtx, tgt, "data.retention_purged", nil, nil, nil, "",
			fmt.Sprintf("data-retention purge removed %d compliance records (anomaly_alerts=%d, closed_campaigns=%d, review_items=%d, break_glass=%d, access_requests=%d, approvals=%d)",
				res.Total(), res.AnomalyAlerts, res.ClosedAccessReviews, res.AccessReviewItems,
				res.BreakGlass, res.ResolvedAccessRequests, res.AccessRequestApprovals))
		return nil
	})
	if errors.Is(txErr, errNothingRemoved) {
		return &RetentionResult{}, firstErr
	}
	if txErr != nil {
		return &RetentionResult{}, txErr
	}
	return res, firstErr
}
