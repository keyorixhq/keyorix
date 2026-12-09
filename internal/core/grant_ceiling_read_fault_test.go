package core

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestGrantCeilingReadFault_KeepsNotFoundAndRefusals pins the classifier's edges: a
// positive not-found (an unknown role) and an already classified fault pass through
// unchanged, so "unknown role" stays a 400/404 and a fault is never wrapped twice.
func TestGrantCeilingReadFault_KeepsNotFoundAndRefusals(t *testing.T) {
	notFound := fmt.Errorf("role 9: %w", gorm.ErrRecordNotFound)
	err := grantCeilingReadFault("failed to resolve role permissions", notFound)
	assert.False(t, IsStorageReadUnavailable(err), "a positive not-found is not a fault: %v", err)
	assert.ErrorIs(t, err, gorm.ErrRecordNotFound)

	classified := &storageReadFault{cause: errors.New("conn reset")}
	err = grantCeilingReadFault("failed to resolve actor authority", classified)
	assert.True(t, IsStorageReadUnavailable(err))
	var f *storageReadFault
	require.ErrorAs(t, err, &f)
	assert.Same(t, classified, f, "an already classified fault is not wrapped again")

	err = grantCeilingReadFault("failed to resolve actor authority", errors.New("dial tcp: connection refused"))
	assert.True(t, IsStorageReadUnavailable(err))
	assert.Equal(t, "failed to resolve actor authority: "+StorageReadUnavailableMessage, err.Error(), "fixed client text")
}
