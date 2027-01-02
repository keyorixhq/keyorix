// secret_version_purge.go — PurgeOldSecretVersions, the operator command that removes
// every version of a secret except the current one after a leak
// (INFOSEC-VERSION-RETENTION-1; the version limit is in secret_version_retention.go).
package core

import (
	"context"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// PurgeOldSecretVersions removes every version of secret secretID except the current
// one: the operator command after a leaked value, since rotation alone stores a new
// version and keeps the old one. It needs what rotating the secret needs
// (secrets.write with SecretActionRotate, re-checked here as for RollbackSecret). The
// removal and its secret.old_versions_purged row (with the count, never a value)
// commit together. Returns how many versions were removed and the version kept.
// Backups and archives taken earlier still hold the removed versions. Under a
// deployment-wide legal hold it removes nothing and returns ErrLegalHoldActive.
func (c *KeyorixCore) PurgeOldSecretVersions(ctx context.Context, secretID uint, actorID uint, actorName string) (removed int64, current int, err error) {
	if err := c.requireActorActive(ctx, actorID); err != nil {
		return 0, 0, err
	}
	node, err := c.storage.GetSecret(ctx, secretID)
	if err != nil {
		return 0, 0, fmt.Errorf("secret not found: %w", err)
	}
	if err := c.requireSecretActionGate(ctx, actorID, node, permSecretsWrite, SecretActionRotate); err != nil {
		return 0, 0, err
	}
	sink := &auditForwardSink{}
	if err := c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		// A purge is a hard delete: refused under a deployment-wide legal hold
		// (core.ErrLegalHoldActive, 409 at the handler), checked under the shared
		// legal-hold lock before anything is read or removed.
		if herr := refuseUnderLegalHoldInTx(ctx, tx); herr != nil {
			return herr
		}
		// The read only proves the secret has a version (ErrSecretVersionNotFound
		// otherwise). The version reported as kept is the one the prune returns: on
		// PostgreSQL a rotation can commit between this read and the prune's own
		// statement, and the prune keeps the newer one (#6468).
		if _, lerr := tx.GetLatestSecretVersion(ctx, secretID); lerr != nil {
			return lerr
		}
		n, kept, perr := tx.PruneSecretVersions(ctx, secretID, 1)
		if perr != nil {
			return perr
		}
		if kept == 0 {
			return fmt.Errorf("purge old versions of secret %d: no version left: %w", secretID, storage.ErrSecretVersionNotFound)
		}
		current = kept
		removed = n
		uid := actorID
		row := mutationAuditRow{
			eventType: EventSecretOldVersionsPurged,
			userID:    &uid,
			secretID:  node.ID,
			projectID: node.ProjectID,
			username:  actorName,
			description: fmt.Sprintf("%s removed %d old version(s) of secret %q; version %d is kept",
				actorName, n, node.Name, current),
		}
		if a, ok := secretMutationAuditFromContext(ctx); ok {
			row.ip, row.userAgent, row.clientOrigin = a.IP, a.UserAgent, a.ClientOrigin
		}
		return c.writeMutationAuditTx(ctx, tx, sink, row)
	}); err != nil {
		return 0, 0, err
	}
	sink.Flush(c)
	return removed, current, nil
}
