package core

// secret_dependency_remove_oracle_test.go — #5316. RemoveSecretDependency is scoped
// to a focal secret the caller is authorized on. An edge ID that does not exist and
// an edge ID that exists but references other secrets must get the one identical
// answer (same sentinel, same error type, same text), or a caller can probe which
// edge IDs exist on secrets it has no grant on.

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestRemoveSecretDependency_AbsentAndForeignEdgeAnswerIdentically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newDepCore(t)
	a := mkSecret(t, db, 1, "a")
	b := mkSecret(t, db, 1, "b")
	focal := mkSecret(t, db, 1, "focal")
	e, err := c.AddSecretDependency(ctx, ActorTypeUser, 1, a, b, "", 0)
	require.NoError(t, err)

	// The same edge ID, asked through the same focal secret: first while the edge
	// exists on a→b (not on focal), then after it is gone.
	errForeign := c.RemoveSecretDependency(ctx, ActorTypeUser, 1, focal, e.ID)
	require.NoError(t, c.RemoveSecretDependency(ctx, ActorTypeUser, 1, a, e.ID))
	errAbsent := c.RemoveSecretDependency(ctx, ActorTypeUser, 1, focal, e.ID)

	require.Error(t, errForeign)
	require.Error(t, errAbsent)
	for name, err := range map[string]error{"foreign edge": errForeign, "absent edge": errAbsent} {
		assert.True(t, errors.Is(err, storage.ErrSecretDependencyNotFound), "%s: want ErrSecretDependencyNotFound, got %v", name, err)
	}
	assert.Equal(t, fmt.Sprintf("%T", errForeign), fmt.Sprintf("%T", errAbsent), "same error type, so the same status on every transport")
	assert.Equal(t, errForeign.Error(), errAbsent.Error(), "byte-for-byte identical text")
	// Status mappers that also match the driver's not-found must see the same chain.
	assert.Equal(t, errors.Is(errForeign, gorm.ErrRecordNotFound), errors.Is(errAbsent, gorm.ErrRecordNotFound),
		"both answers unwrap to the same set of sentinels")

	// A never-issued edge ID answers the same way as well.
	const never = 999999
	errNever := c.RemoveSecretDependency(ctx, ActorTypeUser, 1, focal, never)
	require.Error(t, errNever)
	assert.True(t, errors.Is(errNever, storage.ErrSecretDependencyNotFound))
	assert.Equal(t, fmt.Sprintf("%T", errForeign), fmt.Sprintf("%T", errNever))
}

// A fault on the edge read is not folded into the identical not-found: it stays a
// (retryable) fault, and the edge is not removed.
func TestRemoveSecretDependency_EdgeReadFaultIsNotNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, db := newDepCore(t)
	a := mkSecret(t, db, 1, "a")
	b := mkSecret(t, db, 1, "b")
	e, err := c.AddSecretDependency(ctx, ActorTypeUser, 1, a, b, "", 0)
	require.NoError(t, err)

	fs := faultstorage.NewFaultyStorage(c.storage, &faultstorage.FaultSpec{
		Method: "GetSecretDependency", NthCall: 1, Kind: faultstorage.KindError,
		Err: errors.New("injected: GetSecretDependency"),
	})
	faulty := &KeyorixCore{storage: fs, now: c.now}
	err = faulty.RemoveSecretDependency(ctx, ActorTypeUser, 1, a, e.ID)

	require.True(t, fs.Fired(), "the edge read must have been attempted and faulted")
	require.Error(t, err)
	assert.False(t, errors.Is(err, storage.ErrSecretDependencyNotFound), "a read fault must not read as not-found: %v", err)
	assert.Contains(t, err.Error(), "injected: GetSecretDependency")
	var n int64
	require.NoError(t, db.Model(&models.SecretDependency{}).Where("id = ?", e.ID).Count(&n).Error)
	assert.Equal(t, int64(1), n, "the edge must still exist")

	// Calibration: the same removal without the fault succeeds.
	require.NoError(t, c.RemoveSecretDependency(ctx, ActorTypeUser, 1, a, e.ID))
}
