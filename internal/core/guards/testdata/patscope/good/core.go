package fixture

import "context"

type PersonalAccessToken struct {
	Scopes           string
	ProjectScope     uint
	EnvironmentScope uint
	AllowedCIDRs     string
}

type store interface {
	CreatePersonalAccessToken(ctx context.Context, t *PersonalAccessToken) (*PersonalAccessToken, error)
	GetPersonalAccessTokenByID(ctx context.Context, id uint) (*PersonalAccessToken, error)
	RevokePersonalAccessToken(ctx context.Context, id uint) error
	TouchPersonalAccessToken(ctx context.Context, id uint) error
}

type KeyorixCore struct{ storage store }

// MintPAT builds a NEW row: a composite literal is creation, not an update.
func (c *KeyorixCore) MintPAT(ctx context.Context, scopes string) (*PersonalAccessToken, error) {
	return c.storage.CreatePersonalAccessToken(ctx, &PersonalAccessToken{Scopes: scopes})
}

// RevokeOwnPAT revokes; it never touches the scope fields.
func (c *KeyorixCore) RevokeOwnPAT(ctx context.Context, id uint) error {
	return c.storage.RevokePersonalAccessToken(ctx, id)
}

// unrelated assigns a field called Scopes on something that is not a PAT
// function: not reported.
type OAuthClient struct{ Scopes []string }

func Configure(o *OAuthClient) { o.Scopes = []string{"openid"} }
