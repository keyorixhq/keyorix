package fixture

import "context"

type PATStore interface {
	CreatePersonalAccessToken(ctx context.Context, t *PersonalAccessToken) (*PersonalAccessToken, error)
	ListPersonalAccessTokensByUser(ctx context.Context, userID uint) ([]*PersonalAccessToken, error)
	SetPersonalAccessTokenScopes(ctx context.Context, id uint, scopes string) error
	UpdatePATAllowedCIDRs(ctx context.Context, id uint, cidrs string) error
}
