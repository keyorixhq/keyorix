package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestAuditDeploymentFromMarker reads the id back as the offline verifier does.
func TestAuditDeploymentFromMarker(t *testing.T) {
	id, ok := auditDeploymentFromMarker(auditDeploymentBoundText("abc-1.2_3"))
	assert.True(t, ok)
	assert.Equal(t, "abc-1.2_3", id)
	for _, desc := range []string{"", "audit trail bound", "(deployment )", "(deployment a b)", "(deployment abc) trailing", "(deployment " + string(make([]byte, 65)) + ")"} {
		_, ok := auditDeploymentFromMarker(desc)
		assert.False(t, ok, "%q", desc)
	}
}
