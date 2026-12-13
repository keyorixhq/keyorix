package fixture

import "context"

type core interface {
	Authorize(ctx context.Context, actor uint, perm string) (bool, error)
	CreateRoleWithScope(ctx context.Context, actor uint, name string, perms []uint, scope string) error
}

type H struct{ core core }

// Direct ceiling before the create.
func (h *H) CreateDirect(ctx context.Context, actor uint) error {
	if ok, _ := h.core.Authorize(ctx, actor, "roles.write"); !ok {
		return nil
	}
	return h.core.CreateRoleWithScope(ctx, actor, "r", nil, "")
}

// Ceiling inside a same-package helper called before the create.
func (h *H) CreateViaHelper(ctx context.Context, actor uint) error {
	h.resolveAndAuthorize(ctx, actor)
	return h.core.CreateRoleWithScope(ctx, actor, "r", nil, "")
}

func (h *H) resolveAndAuthorize(ctx context.Context, actor uint) {
	_, _ = h.core.Authorize(ctx, actor, "secrets.read")
}

// Unrelated four-argument CreateRole (storage shape) is not a creator.
type Store interface {
	CreateRole(ctx context.Context, name, desc string) error
}

func (h *H) StorageShape(ctx context.Context, s Store) error {
	return s.CreateRole(ctx, "r", "d")
}
