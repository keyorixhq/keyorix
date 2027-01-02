// secret_reassign_owner.go — bulk owner reassignment: hand every secret a departing
// user owned in a project to a new owner in one call. Completes the offboarding
// workflow — [[secret_orphaned]] finds the secrets a gone owner left behind, this
// re-homes them. Each secret goes through the single-secret transfer, so the same
// authorization (actor is the current owner, or the owner is gone) and the same
// per-secret audit event apply to every one.
package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

// ReassignOwnedSecrets transfers every secret in projectID currently owned by
// fromOwnerID to toOwnerID, returning the number reassigned. Secrets whose individual
// transfer is unauthorized or fails are skipped (best-effort, like the project-wide
// suspend), so a partial failure does not abort the rest; a refused actor and a
// retryable fault (ErrStorageReadUnavailable) stop the run and are returned. Each
// reassignment goes
// through transferOwnership (secret_ownership.go) — the same shared primitive
// TransferSecretOwnership uses — so it is subject to the SAME authorization rules,
// including the new-owner write-tier ceiling and the recovery-path roles.assign
// requirement. Each reassignment is audited as secret.owner_transferred.
//
// #G10: this had no independent authorization of its own — for the offboarding case the
// old owner is gone, so transferOwnership's per-secret rule ("actor is current owner, OR
// the current owner is gone") passed for every secret with no check on the actor's own
// relationship to the project at all, and the per-secret continue-on-error masked any
// denial that DID occur. It required the actor hold secrets.write at the project's
// scope up front, matching the HTTP router's own gate for this route at the time.
//
// That fix addressed the ACTOR-authorization gap but left transferOwnership's own
// new-owner ceiling (secrets.read was enough to become owner) and its unconditional
// recovery path (any secrets.write actor, no admin-tier check) unpatched — the sibling
// half of the same privilege-escalation bug reported against the single-secret path.
// This function's own actor check is now roles.assign, not secrets.write: bulk
// reassignment is ALWAYS the offboarding/recovery case (the very definition of "gone
// owner"), so transferOwnership's per-secret roles.assign requirement on that path
// would otherwise make every non-admin caller's per-secret calls fail and get silently
// skipped by the continue-on-error below — exactly the "denial masked as a silent
// no-op" failure mode #G10 already called out once. Checking it up front, loudly, here
// too avoids repeating that.
func (c *KeyorixCore) ReassignOwnedSecrets(ctx context.Context, actorKind string, actorID, projectID, fromOwnerID, toOwnerID uint) (int, error) {
	if projectID == 0 || fromOwnerID == 0 || toOwnerID == 0 || actorID == 0 {
		return 0, errSecretInvalidf("%s: %s", i18n.T("ErrorValidation", nil), "project ID, from-owner, to-owner and actor ID are required")
	}
	if fromOwnerID == toOwnerID {
		return 0, errSecretInvalidf("%s: %s", i18n.T("ErrorValidation", nil), "from-owner and to-owner must differ")
	}
	if err := c.requireActorActive(ctx, humanActorID(actorID, actorKind == ActorTypeMachine)); err != nil { // #4159
		return 0, err
	}
	if allowed, err := c.AuthorizePrincipal(ctx, actorKind, actorID, permRolesAssign, Scope{ProjectID: projectID}); err != nil {
		return 0, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	} else if !allowed {
		return 0, permissionDeniedf("%s: %s", i18n.T("ErrorPermissionDenied", nil), "not authorized to reassign secrets in this project")
	}
	// The new owner must exist (fail fast — TransferSecretOwnership re-checks per secret).
	if _, err := c.storage.GetUser(ctx, toOwnerID); err != nil {
		return 0, newOwnerLookupError(toOwnerID, err)
	}

	secrets, err := c.listProjectSecrets(ctx, projectID)
	if err != nil {
		return 0, err
	}

	reassigned := 0
	var refused error
	for _, s := range secrets {
		if s.OwnerID != fromOwnerID {
			continue
		}
		// Use the primitive (no per-secret notification) — one summary is sent below.
		if _, err := c.transferOwnership(ctx, s.ID, toOwnerID, actorID, actorKind); err != nil {
			if errors.Is(err, errActingAccountInactive) {
				// ADR-139: the actor was restricted mid-run; every later secret would
				// be refused the same way, and a skip would read as "nothing to move".
				// The summary and the attempted row below still cover what moved.
				refused = err
				break
			}
			if IsStorageReadUnavailable(err) {
				// ACCOUNT-STATE-TAILS-2: a retryable fault (a transaction
				// conflict, tx_conflict.go, or storage unavailable) is not a
				// per-secret refusal; skipping it would report the secret as
				// having nothing to move. Stop and answer it, so the caller
				// retries the rest.
				refused = err
				break
			}
			continue // skip per-secret failures; keep going
		}
		reassigned++
	}
	// One "N secrets reassigned to you" notification instead of one per secret.
	c.notifySecretsReassigned(ctx, toOwnerID, actorID, projectID, reassigned)
	// Written unconditionally: transferOwnership audits each individual
	// transfer, but a reassignment where the old owner has nothing left to
	// hand off (already reassigned, or none writable) would otherwise leave
	// no trail that this bulk operation was attempted (F5, audit-completeness
	// campaign) -- same reasoning as SuspendProjectSecrets/ResumeProjectSecrets.
	pid := projectID
	// audit-best-effort: attempted-summary; each reassignment commits its own row
	c.writeAuditEventFull(ctx, "secret.bulk_reassign_owner_attempted", actorPtr(actorID), nil, &pid, "",
		fmt.Sprintf("project %d bulk-reassign-owner attempted: %d secret(s) reassigned from user %d to user %d",
			projectID, reassigned, fromOwnerID, toOwnerID))
	return reassigned, refused
}
