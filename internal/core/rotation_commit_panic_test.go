package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// A store that panics never returned, so nothing may be reported as stored: the contained
// wrapper turns the panic into an error and the run is a plain failure, not "stored, then
// the backend failed" (REVIEW-5707-DEEP-1 L2).
func TestCommitRotation_StorePanicNotReportedStored(t *testing.T) {
	fake := &commitFakeBackend{name: "commitfake", value: "new-cred"}
	c, db := commitPolicyCore(t, fake)
	var secret models.SecretNode
	require.NoError(t, db.First(&secret, 1).Error)

	applied, err := c.applyBackendRotationStoring(context.Background(), &secret, "", func(string) (*models.SecretNode, error) {
		panic("store exploded")
	})
	require.Error(t, err, "a panicking store must fail the rotation")
	assert.False(t, applied.stored, "a store that panicked never returned and must not be reported as stored")
	assert.NoError(t, applied.storeErr)
	assert.Equal(t, []string{"create-new"}, fake.events, "the backend stopped at the commit; no prior credential was deleted")
}
