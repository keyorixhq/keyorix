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
	got := rotationStoreFailureDetail(errors.New("pq: duplicate key value violates constraint, row (" + columnCanary + ")"))
	assert.NotContains(t, got, columnCanary)
	assert.Contains(t, got, "server log")

	got = rotationStoreFailureDetail(errors.Join(ErrRotatedValueStoredSecretDeleted, errors.New(columnCanary)))
	assert.NotContains(t, got, columnCanary)
	assert.Contains(t, got, "the secret was deleted during the rotation")
}
