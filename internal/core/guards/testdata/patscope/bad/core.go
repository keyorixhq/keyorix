package fixture

import "context"

type PersonalAccessToken struct {
	Scopes           string
	ProjectScope     uint
	EnvironmentScope uint
	AllowedCIDRs     string
}

type store interface {
	GetPersonalAccessTokenByID(ctx context.Context, id uint) (*PersonalAccessToken, error)
	UpdatePersonalAccessToken(ctx context.Context, t *PersonalAccessToken) error
}

type db interface {
	Updates(values any) error
}

type KeyorixCore struct {
	storage store
	db      db
}

// WidenOwnPAT assigns a scope field of an existing token row.
func (c *KeyorixCore) WidenOwnPAT(ctx context.Context, id uint) error {
	pat, err := c.storage.GetPersonalAccessTokenByID(ctx, id)
	if err != nil {
		return err
	}
	pat.ProjectScope = 0
	return c.storage.UpdatePersonalAccessToken(ctx, pat)
}

// RescopeColumns writes the scope column by name.
func (c *KeyorixCore) RescopeColumns(ctx context.Context, id uint) error {
	var pat PersonalAccessToken
	_ = pat
	return c.db.Updates(map[string]any{"scopes": "[]"})
}
