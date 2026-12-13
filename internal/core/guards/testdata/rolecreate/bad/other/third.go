package fixture

import "context"

type core interface {
	Authorize(ctx context.Context, actor uint, perm string) (bool, error)
	CreateRoleWithScope(ctx context.Context, actor uint, name string, perms []uint, scope string) error
}

type T struct{ core core }

// A third transport: the ceiling is present, but no transport classification
// (matrix row / REST / gRPC) covers this directory.
func (t *T) CreateFromThirdTransport(ctx context.Context, actor uint) error {
	if ok, _ := t.core.Authorize(ctx, actor, "roles.write"); !ok {
		return nil
	}
	return t.core.CreateRoleWithScope(ctx, actor, "r", nil, "")
}
