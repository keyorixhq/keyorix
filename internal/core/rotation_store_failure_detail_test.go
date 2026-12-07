// rotation_store_failure_detail_test.go — the classifier behind the store-new-version failure
// stamped into RotationPolicy.LastRotationError (persisted_error_columns_test.go has the
// column tests; this one is separate because the function is new).
package core

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRotationStoreFailureDetail_ClassifiesAndNeverEchoes(t *testing.T) {
	assert.Contains(t, rotationStoreFailureDetail(false, false), "server log")
	assert.NotContains(t, rotationStoreFailureDetail(false, false), "deleted")
	assert.Contains(t, rotationStoreFailureDetail(true, false), "the secret was deleted during the rotation")
	assert.Contains(t, rotationStoreFailureDetail(false, true), MutationAuditUnavailableMessage)
}

// The branch the executor takes is chosen by errors.Is over the sentinel, so a wrapped
// sentinel selects it and the wrapped text, which can carry anything, is never read.
func TestRotationStoreFailureDetail_SelectedBySentinelNotText(t *testing.T) {
	wrapped := errors.Join(ErrMutationAuditUnavailable, errors.New(columnCanary))
	got := rotationStoreFailureDetail(errors.Is(wrapped, ErrRotatedValueStoredSecretDeleted), errors.Is(wrapped, ErrMutationAuditUnavailable))
	assert.Contains(t, got, MutationAuditUnavailableMessage)
	assert.NotContains(t, got, columnCanary)
}
