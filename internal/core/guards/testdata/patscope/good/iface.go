package fixture

import (
	"context"
	"time"
)

type PATStore interface {
	CreatePersonalAccessToken(ctx context.Context, t *PersonalAccessToken) (*PersonalAccessToken, error)
	ListPersonalAccessTokensByUser(ctx context.Context, userID uint) ([]*PersonalAccessToken, error)
	GetPersonalAccessTokenByHash(ctx context.Context, hash string) (*PersonalAccessToken, error)
	RevokePersonalAccessToken(ctx context.Context, id uint) error
	BulkRevokeExpiredPATsByUser(ctx context.Context, userID uint, now time.Time) ([]string, error)
	TouchPersonalAccessToken(ctx context.Context, id uint, usedAt time.Time, staleness time.Duration) error
}
