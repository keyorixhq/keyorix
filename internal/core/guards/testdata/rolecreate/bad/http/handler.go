package fixture

import "context"

type core interface {
	Authorize(ctx context.Context, actor uint, perm string) (bool, error)
	CreateRoleWithScope(ctx context.Context, actor uint, name string, perms []uint, scope string) error
	CreateRole(ctx context.Context, actor uint, name, desc string, perms []uint) error
}

type H struct{ core core }

// No ceiling anywhere in the function.
func (h *H) CreateNoCeiling(ctx context.Context, actor uint) error {
	return h.core.CreateRoleWithScope(ctx, actor, "r", nil, "")
}

// The ceiling runs after the create: too late.
func (h *H) CreateCeilingAfter(ctx context.Context, actor uint) error {
	err := h.core.CreateRoleWithScope(ctx, actor, "r", nil, "")
	_, _ = h.core.Authorize(ctx, actor, "roles.write")
	return err
}

// The helper it calls before the create never authorizes.
func (h *H) CreateHelperNoAuth(ctx context.Context, actor uint) error {
	h.resolveNothing(ctx)
	return h.core.CreateRoleWithScope(ctx, actor, "r", nil, "")
}

func (h *H) resolveNothing(ctx context.Context) {}

// The five-argument wrapper is a creator too.
func (h *H) CreateViaWrapper(ctx context.Context, actor uint) error {
	return h.core.CreateRole(ctx, actor, "r", "d", nil)
}
