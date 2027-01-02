// secret_version_retention.go — how long old secret versions stay in the database
// (INFOSEC-VERSION-RETENTION-1, decision DATA F14). By default every version is kept.
// Two ways to remove old ones while the secret lives:
//
//   - the version limit: secrets.keep_versions (deployment-wide) or a project's own
//     keep_versions. Each write that creates a version (UpdateSecret, RotateSecret,
//     RollbackSecret) then removes the versions older than the newest N, in the
//     same transaction, and audits the count (secret.versions_pruned). There is no
//     scheduler.
//   - PurgeOldSecretVersions, the operator command for a leaked value: it removes
//     every version except the current one (secret.old_versions_purged).
//
// Rotation alone never removes the old value, and neither path reaches backups or
// archives taken earlier: they keep the versions they hold.
package core

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// MinKeepVersions is the lowest version limit accepted, in the deployment config and
// on a project: the previous version must stay for a rollback and for clients that
// have not picked up the new value yet. Mirrors internal/config.MinKeepVersions;
// TestMinKeepVersions_ConfigMatchesCore keeps the two equal.
const MinKeepVersions = 2

// EventSecretVersionsPruned is audited when the version limit removed old versions of
// a secret, in the transaction of the write that created the new version. The row
// carries the count and the limit, never a value.
const EventSecretVersionsPruned = "secret.versions_pruned"

// EventSecretOldVersionsPurged is audited by PurgeOldSecretVersions with the count of
// versions removed.
const EventSecretOldVersionsPurged = "secret.old_versions_purged"

// EventProjectKeepVersionsChanged is audited when a project's version limit is set or
// cleared.
const EventProjectKeepVersionsChanged = "project.keep_versions_changed"

// errKeepVersionsTooLow is the refusal of a limit below MinKeepVersions, worded for
// the operator who sent it.
func errKeepVersionsTooLow(keep int) error {
	return validationErrorf("keep_versions (%d) must be at least %d: the previous version is needed for a rollback "+
		"and for clients that have not picked up the new value yet. Send null to follow the server's secrets.keep_versions",
		keep, MinKeepVersions)
}

// SetDefaultKeepVersions sets the deployment-wide version limit
// (secrets.keep_versions, already checked by Config.Validate). nil keeps every
// version, as does a core that never had it called (CLI local mode). A value below
// MinKeepVersions is refused rather than clamped.
func (c *KeyorixCore) SetDefaultKeepVersions(keep *int) error {
	if keep != nil && *keep < MinKeepVersions {
		return errKeepVersionsTooLow(*keep)
	}
	if keep == nil {
		c.defaultKeepVersions = 0
		return nil
	}
	c.defaultKeepVersions = *keep
	return nil
}

// versionLimitFor returns the version limit that applies to secret: its project's
// keep_versions when set, otherwise the deployment default; 0 means keep every
// version. It is read once per write, before the write's transaction, so a failed
// read never aborts that transaction (a PostgreSQL transaction is dead after a
// failed statement). A project row that is gone falls back to the default; any other
// read fault removes nothing on this write (logged), because keeping a version longer
// is the safe direction and the next write applies the limit again.
func (c *KeyorixCore) versionLimitFor(ctx context.Context, secret *models.SecretNode) int {
	project, err := c.storage.GetProject(ctx, secret.ProjectID)
	switch {
	case err == nil:
		if project.KeepVersions != nil && *project.KeepVersions >= MinKeepVersions {
			return *project.KeepVersions
		}
	case storage.IsProjectNotFound(err):
	default:
		if c.defaultKeepVersions != 0 {
			log.Printf("version limit: reading project %d of secret %d failed, no old version removed on this write: %v",
				secret.ProjectID, secret.ID, err)
		}
		return 0
	}
	return c.defaultKeepVersions
}

// pruneVersionsOverLimitTx applies version limit keep (versionLimitFor) to secret
// inside the transaction that has just stored its new version: the versions older
// than the newest keep go, and secret.versions_pruned is written through tx with the
// count, so the removal never commits unrecorded and a failed audit write removes
// nothing and stores no version. keep 0, or nothing over it, writes nothing.
//
// A version removal is a hard delete, so under a deployment-wide legal hold it does
// not happen: refuseUnderLegalHoldInTx (shared legal-hold lock, then the hold read
// through tx) runs before the delete, and an active hold makes this a no-op. The
// write itself is never refused for a hold: the new version commits and the old
// ones stay until a write after the hold is lifted trims them. Any other failure of
// the check (the hold's status cannot be confirmed) is returned and fails the
// write, as every hold check fails safe.
func (c *KeyorixCore) pruneVersionsOverLimitTx(ctx context.Context, tx storage.Storage, secret *models.SecretNode, keep int, sink *auditForwardSink) error {
	if keep == 0 {
		return nil
	}
	if err := refuseUnderLegalHoldInTx(ctx, tx); err != nil {
		if errors.Is(err, ErrLegalHoldActive) {
			return nil
		}
		return err
	}
	removed, _, err := tx.PruneSecretVersions(ctx, secret.ID, keep)
	if err != nil || removed == 0 {
		return err
	}
	row := mutationAuditRowFor(ctx, EventSecretVersionsPruned, "", "pruned versions of", secret.ID, secret.ProjectID, secret.Name)
	row.description = fmt.Sprintf("version limit removed %d old version(s) of secret %q (keeps the newest %d)", removed, secret.Name, keep)
	return c.writeMutationAuditTx(ctx, tx, sink, row)
}

// SetProjectKeepVersions sets project id's version limit; nil clears it, so the
// project follows secrets.keep_versions again. A value below MinKeepVersions is
// refused. The change and its project.keep_versions_changed row commit together.
// Nothing is removed here: the limit applies at each secret's next version write.
// The caller (transport) has authorised the change.
func (c *KeyorixCore) SetProjectKeepVersions(ctx context.Context, id uint, keep *int) (*models.Project, error) {
	if keep != nil && *keep < MinKeepVersions {
		return nil, errKeepVersionsTooLow(*keep)
	}
	actor, _ := mutationAuditActorFromContext(ctx)
	var updated *models.Project
	if err := c.mutationTx(ctx, true, func(tx storage.Storage, tgt auditTarget) error {
		matched, err := tx.UpdateProjectKeepVersions(ctx, id, keep, c.now())
		if err != nil {
			return err
		}
		if !matched {
			return errProjectGoneMidUpdate()
		}
		if updated, err = tx.GetProject(ctx, id); err != nil {
			return err
		}
		state := "cleared (follows secrets.keep_versions)"
		if keep != nil {
			state = fmt.Sprintf("set to %d", *keep)
		}
		pid := id
		c.writeAuditEventFullOn(ctx, tgt, EventProjectKeepVersionsChanged, actorPtr(actor), nil, &pid, "",
			fmt.Sprintf("version limit of project %q %s", updated.Name, state))
		return nil
	}); err != nil {
		return nil, err
	}
	return updated, nil
}
