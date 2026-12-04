// anomaly_alerting.go — proactive alerting for detected anomalies (NIS2 detection
// & response). Detection (anomaly.go) persists AnomalyAlert rows; this pushes the
// not-yet-alerted ones out — to the project's admins (in-app notification) and to
// the audit trail (event security.anomaly_detected, which the SIEM forwarder picks
// up) — and marks them alerted so each anomaly is announced once. Run by the
// anomaly scheduler after each detection pass when anomaly_alerts is enabled.
package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// EventAnomalyDetected is the audit event type emitted for each anomaly pushed out;
// it flows through the SIEM forwarder like any audit event.
const EventAnomalyDetected = "security.anomaly_detected" // #nosec G101 -- audit event type, not a credential

// EventAnomalyAcknowledged audits an operator dismissing an anomaly alert — a mutation
// of a security-detection record, so WHO dismissed WHICH alert must land on the
// append-only trail (otherwise an attacker could quietly bury an alert about their own
// activity).
const EventAnomalyAcknowledged = "security.anomaly_acknowledged" // #nosec G101 -- audit event type, not a credential

// ErrAnomalyAlertNotFound is returned by AcknowledgeAnomalyAlert when no alert has the
// given id. Match with errors.Is; any other error is a storage fault
// (ErrStorageReadUnavailable).
var ErrAnomalyAlertNotFound = errors.New("anomaly alert not found")

// AcknowledgeAnomalyAlert marks an anomaly alert acknowledged and records who did it on
// the audit trail. actorID is the operator performing the dismissal. The acknowledge is
// gated at the transport by a write-level permission (it mutates a detection record).
func (c *KeyorixCore) AcknowledgeAnomalyAlert(ctx context.Context, actorID, alertID uint) error {
	// Look the alert up first: the storage write reports a missing row only as text,
	// and a text match would read a write FAULT as "no such alert" (ERR-FOLD-HANDLERS-1).
	alerts, err := c.storage.ListAnomalyAlerts(ctx, nil)
	if err != nil {
		return &storageReadFault{cause: err}
	}
	if !slices.ContainsFunc(alerts, func(a models.AnomalyAlert) bool { return a.ID == alertID }) {
		return ErrAnomalyAlertNotFound
	}
	var aid *uint
	if actorID != 0 {
		a := actorID
		aid = &a
	}
	// #4718: the acknowledgement and its row commit in ONE transaction
	// (withAuditedMutation, fail closed): dismissing a detection takes it out of
	// the open-alert views, so it must not happen without a record of who did it.
	return c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := tx.AcknowledgeAnomalyAlert(ctx, alertID, actorID, c.now()); err != nil {
			return fmt.Errorf("failed to acknowledge anomaly alert: %w", err)
		}
		c.writeAuditEventFullOn(ctx, tgt, EventAnomalyAcknowledged, aid, nil, nil, "",
			fmt.Sprintf("anomaly alert %d acknowledged (dismissed) by user %d", alertID, actorID))
		return nil
	})
}

// AnomalyAlertRunError is AlertNewAnomalies' error when some anomalies could not be
// announced. The count returned beside it is what WAS committed, so a caller reports
// that (a partial success) instead of treating the run as having changed nothing
// (#5069). Unwrap exposes the per-anomaly causes (ErrMutationAuditUnavailable during
// an audit outage).
type AnomalyAlertRunError struct {
	Failed int   // anomalies left unalerted for the next pass
	Total  int   // anomalies the run tried (excluding those a concurrent run claimed)
	Err    error // the joined per-anomaly causes
}

func (e *AnomalyAlertRunError) Error() string {
	return fmt.Sprintf("%d of %d new anomaly alert(s) could not be announced and stay unalerted for the next pass: %v", e.Failed, e.Total, e.Err)
}

func (e *AnomalyAlertRunError) Unwrap() error { return e.Err }

// AlertNewAnomalies pushes every not-yet-alerted anomaly to the project's admins
// and the audit/SIEM pipeline, marking each alerted. Returns the number announced.
// Idempotent per anomaly: an already-alerted anomaly is skipped, and the mark is a
// compare-and-set, so two concurrent runs announce each anomaly once between them
// (#5039). An anomaly whose security.anomaly_detected row could not be written stays
// unalerted and is counted in the returned *AnomalyAlertRunError; the others are
// still announced and counted in the first return value.
func (c *KeyorixCore) AlertNewAnomalies(ctx context.Context) (int, error) {
	alerts, err := c.storage.ListUnalertedAnomalyAlerts(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to list unalerted anomalies: %w", err)
	}
	announced, skipped := 0, 0
	var failed []error
	for i := range alerts {
		a := &alerts[i]

		// Resolve the owning project (for scoping the audit event + admin notify).
		// Set sid for the audit event in the same block to avoid a second branch.
		var projectID uint
		var sid *uint
		if a.SecretNodeID != 0 {
			sID := a.SecretNodeID
			sid = &sID
			if s, err := c.storage.GetSecret(ctx, a.SecretNodeID); err == nil && s != nil {
				projectID = s.ProjectID
			}
		}

		// Audit + SIEM: a security event for the SOC, regardless of project.
		var pid *uint
		if projectID != 0 {
			p := projectID
			pid = &p
		}
		// The detector raised this, not the accessor: actor system / type system on
		// every path (a scheduler pass and an admin's on-demand run alike), with the
		// real accessor named in the description (#4187). Without the tag a request-
		// context run stored type user, no user id and the accessor's IP, which the
		// audit view shows as actor "unknown".
		desc := fmt.Sprintf("anomaly (%s, %s): %s", a.AlertType, a.Severity, a.Description)
		if a.AccessedBy != "" {
			desc += fmt.Sprintf(" [accessor: %s]", a.AccessedBy)
		}
		// The alert is marked alerted and its row written in ONE transaction, the
		// row last (withAuditedMutation, fail closed). A row the audit log refuses
		// leaves the alert unalerted, so the next pass announces it again; before,
		// the row was best-effort and the alert was marked anyway, so a refused row
		// meant the anomaly was never announced to the SOC.
		if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
			if err := tx.MarkAnomalyAlertAlerted(ctx, a.ID); err != nil {
				return err
			}
			c.writeAuditEventFullOn(WithActorType(ctx, ActorTypeSystem), tgt, EventAnomalyDetected, nil, sid, pid, a.IPAddress, desc)
			return nil
		}); err != nil {
			if errors.Is(err, storage.ErrAnomalyAlertAlreadyAlerted) {
				// Another run (the scheduler or an admin trigger) claimed it between our
				// list and our mark and announced it, or it was purged meanwhile: nothing
				// was written here (#5039).
				log.Printf("anomaly alert %d already announced by a concurrent run (or no longer present); skipped", a.ID)
				skipped++
				continue
			}
			log.Printf("SECURITY: anomaly alert %d (project %d) could not be announced (left unalerted, retried on the next pass): %v", a.ID, projectID, err)
			failed = append(failed, err)
			continue
		}

		// In-app: alert the project's approver-role members, after the commit. The
		// audit/SIEM event above is already durable, so this is a detection-latency
		// gap on failure, not a control failure — surface it loudly rather than
		// swallowing it (#166, same silent-fail-on-ListProjectMembers-error pattern
		// as notifyBreakGlassAdmins).
		if nerr := c.notifyAnomalyAdmins(ctx, projectID, a); nerr != nil {
			log.Printf("SECURITY: anomaly alert %d (project %d): admin notification failed: %v", a.ID, projectID, nerr)
		}
		announced++
	}
	if len(failed) > 0 {
		return announced, &AnomalyAlertRunError{Failed: len(failed), Total: len(alerts) - skipped, Err: errors.Join(failed...)}
	}
	if announced == 0 {
		// No unalerted anomalies is the common case (this job runs on a schedule),
		// but a run producing zero per-anomaly EventAnomalyDetected events above
		// must still leave SOME audit trail that the job ran (F4, audit-
		// completeness campaign) — otherwise an on-demand trigger of an empty
		// queue is indistinguishable from the job never running at all. That
		// includes a run whose every listed anomaly a concurrent run claimed first.
		auditCtx, userID := adminJobAuditContext(ctx)
		desc := "anomaly-alerts job ran: 0 unalerted anomalies"
		if skipped > 0 {
			desc = fmt.Sprintf("anomaly-alerts job ran: 0 announced, %d already announced by a concurrent run", skipped)
		}
		c.writeAuditEvent(auditCtx, "admin_job.anomaly_alerts_run", userID, nil, desc)
	}
	return announced, nil
}

// notifyAnomalyAdmins sends an in-app alert to the project's admins
// (projectAdminRecipients: approver-role members + install-wide admins).
// With no resolvable project the in-app notify is skipped (the audit + SIEM event
// still carries it) — not an error. Individual notify() delivery stays best-effort,
// but a failure to list the project's members is a distinct, louder failure mode
// (no admin was even considered), so that's returned as an error (#166).
func (c *KeyorixCore) notifyAnomalyAdmins(ctx context.Context, projectID uint, a *models.AnomalyAlert) error {
	if projectID == 0 {
		return nil
	}
	recipients, rerr := c.projectAdminRecipients(ctx, projectID)
	pid := projectID
	title := fmt.Sprintf("Anomaly detected (%s)", a.Severity)
	msg := fmt.Sprintf("%s on secret %q by %s from %s — %s", a.AlertType, a.SecretName, a.AccessedBy, a.IPAddress, a.Description)
	link := fmt.Sprintf("/projects/%d", projectID)
	// Notify whoever WAS resolved even when part of the resolution failed.
	for _, uid := range recipients {
		c.notify(ctx, uid, EventAnomalyDetected, title, msg, &pid, link)
	}
	return rerr
}
