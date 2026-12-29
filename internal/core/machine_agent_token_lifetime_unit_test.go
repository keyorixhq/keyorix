package core

import (
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
)

// The ceiling's edges: exactly 90 days passes (with the transport skew), one
// minute past the skew does not; a nil identity type is not an agent.
func TestRequireAgentTokenLifetime(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	agent := &models.MachineIdentity{IdentityType: MachineTypeAgent}
	edge := now.AddDate(0, 0, 90)
	assert.NoError(t, requireAgentTokenLifetime(agent, &edge, now))
	skew := edge.Add(agentTokenLifetimeSkew)
	assert.NoError(t, requireAgentTokenLifetime(agent, &skew, now))
	past := skew.Add(time.Second)
	assert.ErrorIs(t, requireAgentTokenLifetime(agent, &past, now), ErrInvalidInput)
	assert.ErrorIs(t, requireAgentTokenLifetime(agent, nil, now), ErrInvalidInput)
	for _, typ := range []string{MachineTypeService, ""} {
		other := &models.MachineIdentity{IdentityType: typ}
		assert.NoError(t, requireAgentTokenLifetime(other, nil, now), "type %q", typ)
	}
}
