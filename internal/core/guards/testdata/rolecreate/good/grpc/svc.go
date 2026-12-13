package fixture

import "context"

type core interface {
	Authorize(ctx context.Context, actor uint, perm string) (bool, error)
	CreateRoleWithScope(ctx context.Context, actor uint, name string, perms []uint, scope string) error
}

type S struct{ core core }

func (s *S) CreateRole(ctx context.Context, actor uint) error {
	ids := s.resolvePermissionIDs(ctx, actor)
	return s.core.CreateRoleWithScope(ctx, actor, "r", ids, "")
}

func (s *S) resolvePermissionIDs(ctx context.Context, actor uint) []uint {
	_, _ = s.core.Authorize(ctx, actor, "secrets.read")
	return nil
}
