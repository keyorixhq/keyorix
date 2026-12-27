package storagetest

import (
	"context"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func (hs *HookStore) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
	if hk := hs.h.GetUserByEmail; hk != nil {
		return hk(hs.Storage, ctx, email)
	}
	return hs.Storage.GetUserByEmail(ctx, email)
}

func (hs *HookStore) GetUserBySSOOwner(ctx context.Context, provider, subject string) (*models.User, error) {
	if hk := hs.h.GetUserBySSOOwner; hk != nil {
		return hk(hs.Storage, ctx, provider, subject)
	}
	return hs.Storage.GetUserBySSOOwner(ctx, provider, subject)
}

func (hs *HookStore) GetUser(ctx context.Context, id uint) (*models.User, error) {
	if hk := hs.h.GetUser; hk != nil {
		return hk(hs.Storage, ctx, id)
	}
	return hs.Storage.GetUser(ctx, id)
}

func (hs *HookStore) GetUserByUsername(ctx context.Context, username string) (*models.User, error) {
	if hk := hs.h.GetUserByUsername; hk != nil {
		return hk(hs.Storage, ctx, username)
	}
	return hs.Storage.GetUserByUsername(ctx, username)
}

func (hs *HookStore) ListUsers(ctx context.Context, filter *storage.UserFilter) ([]*models.User, int64, error) {
	if hk := hs.h.ListUsers; hk != nil {
		return hk(hs.Storage, ctx, filter)
	}
	return hs.Storage.ListUsers(ctx, filter)
}

func (hs *HookStore) LockUserForUpdate(ctx context.Context, id uint) (*models.User, error) {
	if hk := hs.h.LockUserForUpdate; hk != nil {
		return hk(hs.Storage, ctx, id)
	}
	return hs.Storage.LockUserForUpdate(ctx, id)
}

func (hs *HookStore) SetAccountStateIfMatches(ctx context.Context, id uint, fromState string, toState string, updatedAt time.Time) (bool, error) {
	if hk := hs.h.SetAccountStateIfMatches; hk != nil {
		return hk(hs.Storage, ctx, id, fromState, toState, updatedAt)
	}
	return hs.Storage.SetAccountStateIfMatches(ctx, id, fromState, toState, updatedAt)
}

func (hs *HookStore) SetAccountState(ctx context.Context, id uint, state string, updatedAt time.Time) error {
	if hk := hs.h.SetAccountState; hk != nil {
		return hk(hs.Storage, ctx, id, state, updatedAt)
	}
	return hs.Storage.SetAccountState(ctx, id, state, updatedAt)
}

func (hs *HookStore) UpdateLastLogin(ctx context.Context, userID uint, loginAt time.Time) error {
	if hk := hs.h.UpdateLastLogin; hk != nil {
		return hk(hs.Storage, ctx, userID, loginAt)
	}
	return hs.Storage.UpdateLastLogin(ctx, userID, loginAt)
}

func (hs *HookStore) UpdateLoginLockoutState(ctx context.Context, id uint, attempts int, lastFailedAt *time.Time, lockedUntil *time.Time, lockoutCount int) error {
	if hk := hs.h.UpdateLoginLockoutState; hk != nil {
		return hk(hs.Storage, ctx, id, attempts, lastFailedAt, lockedUntil, lockoutCount)
	}
	return hs.Storage.UpdateLoginLockoutState(ctx, id, attempts, lastFailedAt, lockedUntil, lockoutCount)
}
