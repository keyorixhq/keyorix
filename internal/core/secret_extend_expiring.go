// secret_extend_expiring.go — bulk expiry renewal: push out the expiration of every
// secret in a project that is expiring (or already expired) within a window, in one
// call. The expiring list ([[secret_expiring]]) and the hygiene summary surface these;
// this is the remediation — renew them before they lapse instead of editing each by
// hand. Never reads or changes a secret's value. Project-scoped (route-gated
// secrets.write). Parallels the bulk reassign-owner / suspend-all operations.
package core

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

const defaultExtendWindowDays = 90

// ExtendExpiringSecrets sets a new expiration of now+newWindowDays on every secret in
// the project expiring within withinDays (already-expired included), and returns the
// number extended. A secret whose current expiration is already later than the new one
// is left untouched (this only ever pushes expiry out, never pulls it in). Best-effort:
// a per-secret update failure is skipped so one bad row doesn't abort the rest. Each
// renewal is audited as secret.updated. truncated is true when more secrets matched
// the window than ListExpiringSecrets returned (#G24) — the sweep still renews the
// soonest-expiring ones first (storage orders by expiration ascending), but a caller
// with more matching secrets than the scan cap must know not every one was renewed.
func (c *KeyorixCore) ExtendExpiringSecrets(ctx context.Context, projectID uint, withinDays, newWindowDays int, actor string, actorID uint) (extended int, truncated bool, err error) {
	if err := refuseMachineActor(ctx, actorID); err != nil { // #4162
		return 0, false, err
	}
	if projectID == 0 || actorID == 0 {
		return 0, false, fmt.Errorf("project ID and actor ID are required")
	}
	if newWindowDays <= 0 {
		newWindowDays = defaultExtendWindowDays
	}
	if newWindowDays > maxExpiringWindowDays {
		newWindowDays = maxExpiringWindowDays
	}
	if err := c.requireActorActive(ctx, actorID); err != nil { // #4159
		return 0, false, err
	}
	// The route gate, decided in core (#4657, as SuspendProjectSecretsWithOptions):
	// secrets.write at the project, before any secret is read or extended. A
	// per-secret grant does not stand in for it; the per-secret re-check below
	// still runs on top. A refusal extends nothing and writes no audit row.
	if err := c.requireScopedGate(ctx, actorID, permSecretsWrite, Scope{ProjectID: projectID}); err != nil {
		return 0, false, err
	}
	newExpiry := c.now().Add(time.Duration(newWindowDays) * 24 * time.Hour).UTC()
	auditCtx := defaultSecretMutationAudit(ctx, SecretMutationAudit{UserID: actorID, Username: actor})

	secrets, truncated, err := c.ListExpiringSecrets(ctx, projectID, withinDays)
	if err != nil {
		return 0, false, err
	}

	for _, s := range secrets {
		// Re-check per-secret write authorization (owner/share). The project-wide
		// secrets.write route gate is not sufficient on its own — the single-secret PUT
		// path enforces this too, so a caller who can't update a secret individually must
		// not be able to via the bulk op. Skip (don't abort) on denial. An OWNER who
		// holds no secrets.write is skipped too (#4508 sibling, CORE-AUTHZ-RACE-NOV-1
		// item 2): the route gate refuses them.
		if err := c.enforceSecretWriteGate(ctx, s.ID, actorID, SecretActionUpdateLifecycle, SecretActionUpdateLifecycle); err != nil {
			if IsStorageReadUnavailable(err) {
				log.Printf("bulk extend: secret %d skipped, permission re-check read failed: %s", s.ID, StorageReadFaultDetail(err))
			}
			continue
		}
		// Only push expiry out, never in — skip a secret already dated past the new window.
		if s.Expiration != nil && !s.Expiration.Before(newExpiry) {
			continue
		}
		// #2695: expiration only — see ClassifySecret's comment. #4719: committed
		// with its secret.updated row; a refused row extends nothing (skipped, as
		// any other per-secret failure).
		matched, uerr := c.writeSecretFieldsAudited(ctx, s.ID, storage.SecretFieldUpdate{
			SetExpiration: true, Expiration: &newExpiry,
		}, mutationAuditRowFor(auditCtx, evtSecretUpdated, "update", "updated", s.ID, projectID, s.Name))
		if uerr != nil || !matched {
			if uerr != nil {
				log.Printf("bulk extend: secret %d not extended: %v", s.ID, uerr)
			}
			continue // best-effort: skip per-secret failures, keep going
		}
		s.Expiration = &newExpiry
		extended++
	}
	// Written unconditionally: each renewal audits as secret.updated, but a
	// sweep that finds nothing to extend (empty window, or nothing writable)
	// would otherwise leave no trail that this bulk operation was attempted
	// (F5, audit-completeness campaign) -- same reasoning as
	// SuspendProjectSecrets/ResumeProjectSecrets.
	pid := projectID
	// audit-best-effort: attempted-summary; each extension commits its own row
	c.writeAuditEventFull(ctx, "secret.bulk_extend_expiring_attempted", actorPtr(actorID), nil, &pid, "",
		fmt.Sprintf("project %d bulk-extend-expiring attempted (within %d day(s), new window %d day(s)): %d secret(s) extended",
			projectID, withinDays, newWindowDays, extended))
	return extended, truncated, nil
}
