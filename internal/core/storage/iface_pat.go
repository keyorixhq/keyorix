package storage

import (
	"context"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// PATOwnerState is a PAT owner's account state as
// GetPersonalAccessTokenWithOwnerByHash reads it alongside the token row.
type PATOwnerState struct {
	// Found is false when no live users row exists for the token's UserID
	// (hard-deleted, or soft-deleted). IsActive and AccountState are then zero.
	Found        bool
	IsActive     bool
	AccountState string
}

// PATStore is the Storage slice for personal access tokens.
// Storage (interface.go) embeds it; the method set of Storage is the union of
// the per-domain interfaces, so callers and implementers are unaffected.
type PATStore interface {
	// Personal Access Token Management (ADR-027) — user-owned bearer credentials.
	CreatePersonalAccessToken(ctx context.Context, t *models.PersonalAccessToken) (*models.PersonalAccessToken, error)
	ListPersonalAccessTokensByUser(ctx context.Context, userID uint) ([]*models.PersonalAccessToken, error)
	// ListActivePersonalAccessTokens returns every non-revoked PAT across all users —
	// the deployment-wide view for token-hygiene auditing (stale / expired-but-active).
	ListActivePersonalAccessTokens(ctx context.Context) ([]*models.PersonalAccessToken, error)
	GetPersonalAccessTokenByID(ctx context.Context, id uint) (*models.PersonalAccessToken, error)
	// LockPersonalAccessTokenForShare re-reads PAT id inside a transaction. On
	// Postgres it takes SELECT ... FOR SHARE on the row, so it serializes against
	// a revocation, which UPDATEs (and so row-locks) the token before its
	// descendant sweep runs. It is the parent re-check of a PAT mint (F-042-1),
	// called AFTER the child insert on the transaction-scoped Storage (the same
	// write-then-check contract as LockLiveProject). A missing row is
	// ErrPersonalAccessTokenNotFound.
	LockPersonalAccessTokenForShare(ctx context.Context, id uint) (*models.PersonalAccessToken, error)
	GetPersonalAccessTokenByHash(ctx context.Context, hash string) (*models.PersonalAccessToken, error)
	// GetPersonalAccessTokenWithOwnerByHash is GetPersonalAccessTokenByHash
	// plus the owning account's state, read in the same statement. It is the
	// auth-cache-hit re-check (core.CurrentPATRestriction), so a cached PAT
	// stays at one storage read per request while still seeing a suspended,
	// deactivated or deleted owner. A missing token row is the same error as
	// GetPersonalAccessTokenByHash's; a missing (or soft-deleted) owner row is
	// not an error, it is owner.Found == false.
	GetPersonalAccessTokenWithOwnerByHash(ctx context.Context, hash string) (pat *models.PersonalAccessToken, owner PATOwnerState, err error)
	RevokePersonalAccessToken(ctx context.Context, id uint) error
	// RevokeAllPersonalAccessTokensForUser revokes every active PAT for a user and returns
	// their token hashes (for immediate auth-cache eviction). Used on a password change/
	// reset so PATs die with the password.
	RevokeAllPersonalAccessTokensForUser(ctx context.Context, userID uint) ([]string, error)
	TouchPersonalAccessToken(ctx context.Context, id uint, usedAt time.Time, staleness time.Duration) error
	// ListExpiredPATsByUser returns all non-revoked PATs for userID whose ExpiresAt
	// is in the past (expired but never explicitly revoked). Ordered newest first.
	ListExpiredPATsByUser(ctx context.Context, userID uint, now time.Time) ([]*models.PersonalAccessToken, error)
	// BulkRevokeExpiredPATsByUser revokes every non-revoked, expired PAT belonging to
	// userID (ExpiresAt < now) and returns their token hashes for cache eviction.
	BulkRevokeExpiredPATsByUser(ctx context.Context, userID uint, now time.Time) ([]string, error)
	// ListExpiringPATs returns every non-revoked PersonalAccessToken whose ExpiresAt
	// is non-nil and strictly before before (i.e. will expire before that instant).
	// Used by CheckTokenExpiry to find tokens approaching their deadline.
	ListExpiringPATs(ctx context.Context, before time.Time) ([]models.PersonalAccessToken, error)
}
