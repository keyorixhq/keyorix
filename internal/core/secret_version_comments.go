// secret_version_comments.go — free-text annotations on secret versions.
//
// A SecretVersionComment records why a specific version was created or changed,
// providing a human-readable audit trail alongside the cryptographic version history.
package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// CreateVersionCommentRequest carries all fields needed to create a comment.
// The handler resolves the authenticated user from the middleware context and
// populates UserID/Username before calling CreateSecretVersionComment.
type CreateVersionCommentRequest struct {
	SecretID  uint
	VersionID uint
	Comment   string
	UserID    uint
	Username  string
}

// versionBelongsToSecret confirms versionID is actually one of secretID's own
// versions, so a caller authorized on secretID (the router already checked
// that) cannot supply an arbitrary versionID belonging to a different,
// unauthorized secret and reach its comments (#G53 — BOLA via an
// un-cross-checked sub-resource ID).
func (k *KeyorixCore) versionBelongsToSecret(ctx context.Context, secretID, versionID uint) error {
	versions, err := k.GetSecretVersions(ctx, secretID)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if v.ID == versionID {
			return nil
		}
	}
	return storage.NotFound(storage.ErrSecretVersionNotFound,
		fmt.Sprintf("%s: version %d does not belong to secret %d", i18n.T("ErrorVersionNotFound", nil), versionID, secretID), nil)
}

// CreateSecretVersionComment annotates a secret version with a free-text comment.
func (k *KeyorixCore) CreateSecretVersionComment(ctx context.Context, req CreateVersionCommentRequest) (*models.SecretVersionComment, error) {
	if req.Comment == "" {
		return nil, errors.New("comment is required")
	}
	if err := k.versionBelongsToSecret(ctx, req.SecretID, req.VersionID); err != nil {
		return nil, err
	}
	c := &models.SecretVersionComment{
		VersionID: req.VersionID,
		SecretID:  req.SecretID,
		UserID:    req.UserID,
		Username:  req.Username,
		Comment:   req.Comment,
	}
	if err := k.storage.CreateSecretVersionComment(ctx, c); err != nil {
		return nil, err
	}
	sid := req.SecretID
	// audit-best-effort: not security state: a free-text annotation (also docs/audit-discard-exempt.d)
	k.writeAuditEventFull(ctx, "secret.version_comment_created", actorPtr(req.UserID), &sid, nil, "",
		fmt.Sprintf("comment added to secret %d version %d", req.SecretID, req.VersionID))
	return c, nil
}

// ListSecretVersionComments returns all comments for versionID, oldest first —
// scoped to secretID so the caller (already authorized on secretID by the
// router) cannot list another secret's comments via its VersionID (#G53).
func (k *KeyorixCore) ListSecretVersionComments(ctx context.Context, secretID, versionID uint) ([]models.SecretVersionComment, error) {
	if err := k.versionBelongsToSecret(ctx, secretID, versionID); err != nil {
		return nil, err
	}
	return k.storage.ListSecretVersionComments(ctx, secretID, versionID)
}

// DeleteSecretVersionComment removes the comment with the given ID, but only if
// it belongs to secretID/versionID — cross-checked at both this layer and the
// storage layer (#G53).
func (k *KeyorixCore) DeleteSecretVersionComment(ctx context.Context, secretID, versionID, id uint) error {
	if err := k.versionBelongsToSecret(ctx, secretID, versionID); err != nil {
		return err
	}
	return k.storage.DeleteSecretVersionComment(ctx, secretID, versionID, id)
}

// LogSecretVersionCommentDeleted records a version-comment deletion. actorID
// is the deleting user (0 = none). Standalone method since
// DeleteSecretVersionComment takes no actor parameter (F5, audit-completeness
// campaign) -- same reasoning as LogRoleCreated/LogRoleUpdated/LogRoleDeleted
// (audit.go). The REST handler calls this explicitly once it has the actor.
func (k *KeyorixCore) LogSecretVersionCommentDeleted(ctx context.Context, actorID, secretID, versionID, commentID uint) {
	sid := secretID
	// audit-best-effort: not security state: a free-text annotation; called by the REST handler after the delete
	k.writeAuditEventFull(ctx, "secret.version_comment_deleted", actorPtr(actorID), &sid, nil, "",
		fmt.Sprintf("comment %d deleted from secret %d version %d", commentID, secretID, versionID))
}
