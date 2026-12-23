// rotation_ref_refusal_message_test.go — the gRPC text for a rotation_ref refusal comes from
// the typed refusal only, never from whatever wraps it (code-scanning keyorix-raw-error-to-client).
package core

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRotationRefRefusalMessage_OnlyForTypedRefusal(t *testing.T) {
	refusal := &rotationRefRefusal{ref: "postgres", backend: "pg", reason: errors.New(`role "postgres" is not permitted`)}
	msg, ok := RotationRefRefusalMessage(fmt.Errorf("wrapper with internal detail: %w", refusal))
	require.True(t, ok)
	assert.Equal(t, refusal.Error(), msg)
	assert.NotContains(t, msg, "internal detail", "text from whatever wraps the refusal is not echoed")

	_, ok = RotationRefRefusalMessage(errors.New("dial tcp 10.0.0.5:5432: connection refused"))
	assert.False(t, ok)
	_, ok = RotationRefRefusalMessage(nil)
	assert.False(t, ok)
}
