package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/pkg/machinetypes"
)

// ADR-061 Amendment 1: `agent` is a valid machine identity type, set at
// creation only; nothing else about the accepted set changes.
func TestValidMachineTypes_IncludesAgentAndNothingElseNew(t *testing.T) {
	t.Parallel()
	got := make([]string, 0, len(validMachineTypes))
	for k := range validMachineTypes {
		got = append(got, k)
	}
	assert.ElementsMatch(t, []string{"ci", "k8s", "service", "automation", "other", "node", "agent"}, got)
	// The CLI --type help is generated from pkg/machinetypes.All: the validated set IS that list.
	assert.ElementsMatch(t, machinetypes.All, got)
	// Every exported type constant is in it.
	for _, c := range []string{MachineTypeCI, MachineTypeK8s, MachineTypeService, MachineTypeAutomation, MachineTypeOther, MachineTypeNode, MachineTypeAgent} {
		assert.True(t, machinetypes.Valid(c), "constant %q missing from pkg/machinetypes", c)
	}
}

func TestCreateMachineIdentity_AgentTypeAcceptedUnknownRefused(t *testing.T) {
	t.Parallel()
	c, _ := newBootstrappedCore(t)
	ctx := context.Background()

	m, err := c.CreateMachineIdentity(ctx, 1, "assistant", "agent", "", "", 0, 0)
	require.NoError(t, err, "--type agent must be accepted")
	assert.Equal(t, MachineTypeAgent, m.IdentityType)

	got, err := c.storage.GetMachineIdentity(ctx, m.ID)
	require.NoError(t, err)
	assert.Equal(t, "agent", got.IdentityType, "the type is persisted as the plain string")

	_, err = c.CreateMachineIdentity(ctx, 1, "robot", "robot", "", "", 0, 0)
	require.Error(t, err, "an unknown type is still refused")
	assert.Contains(t, err.Error(), "invalid identity_type")
	assert.Contains(t, err.Error(), "agent", "the refusal lists agent among the valid types")
}
