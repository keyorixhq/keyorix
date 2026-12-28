package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestAgentValueRelease_EnvironmentScopedGrantTable decides whether the agent
// value-release gate honours a `project_agent_static_values` grant scoped to one
// environment (`keyorix machine grant-role --environment`, docs/howto-enable-mcp.md):
// it must release a secret in that environment and never one in another
// environment of the same project. Grants go through AssignMachineRole /
// RemoveMachineRole, the path the REST handler and the CLI use, not straight to storage.
func TestAgentValueRelease_EnvironmentScopedGrantTable(t *testing.T) {
	t.Parallel()
	const releaseRole = "project_agent_static_values"

	type scopeKind int
	const (
		atProject scopeKind = iota
		atEnvA
		atEnvB
	)

	tests := []struct {
		name       string
		grant      []scopeKind // release grants made, in order
		revoke     []scopeKind // release grants removed afterwards, each with exactly its own scope
		wantInEnvA bool
		wantInEnvB bool
		// revokeMisses: the revoke names a scope that holds no grant; storage matches the scope
		// exactly, so it answers "role not assigned" and removes nothing (the CLI help says so).
		revokeMisses bool
	}{
		{name: "grant at project scope releases both environments", grant: []scopeKind{atProject}, wantInEnvA: true, wantInEnvB: true},
		{name: "grant at environment A releases A only", grant: []scopeKind{atEnvA}, wantInEnvA: true, wantInEnvB: false},
		{name: "grant at environment B releases B only", grant: []scopeKind{atEnvB}, wantInEnvA: false, wantInEnvB: true},
		{name: "grants at A and B release both", grant: []scopeKind{atEnvA, atEnvB}, wantInEnvA: true, wantInEnvB: true},
		{name: "no release grant releases nothing", grant: nil, wantInEnvA: false, wantInEnvB: false},
		{name: "revoked project grant releases nothing", grant: []scopeKind{atProject}, revoke: []scopeKind{atProject}},
		{name: "revoked environment A grant releases nothing", grant: []scopeKind{atEnvA}, revoke: []scopeKind{atEnvA}},
		{
			name:  "revoking the project-wide grant leaves the environment A grant live",
			grant: []scopeKind{atEnvA}, revoke: []scopeKind{atProject}, revokeMisses: true, wantInEnvA: true, wantInEnvB: false,
		},
		{
			name:  "revoking environment A leaves the project-wide grant live",
			grant: []scopeKind{atProject}, revoke: []scopeKind{atEnvA}, revokeMisses: true, wantInEnvA: true, wantInEnvB: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newAgentReleaseWorld(t)
			ctx := context.Background()
			secretB, err := w.st.CreateSecret(ctx, &models.SecretNode{
				Name: "db-password-b", ProjectID: w.project.ID, EnvironmentID: w.envB.ID, Type: "password",
				IsSecret: true, Status: "active", Classification: "internal",
			})
			require.NoError(t, err)
			_, err = w.st.CreateSecretVersion(ctx, &models.SecretVersion{
				SecretNodeID: secretB.ID, VersionNumber: 1, EncryptedValue: []byte(agentReleaseTestValue),
			})
			require.NoError(t, err)

			scopeOf := func(k scopeKind) storage.Scope {
				switch k {
				case atEnvA:
					return storage.Scope{ProjectID: w.project.ID, EnvironmentID: w.env.ID}
				case atEnvB:
					return storage.Scope{ProjectID: w.project.ID, EnvironmentID: w.envB.ID}
				default:
					return storage.Scope{ProjectID: w.project.ID}
				}
			}

			agent := w.machine(t, "agent-env-table", MachineTypeAgent)
			// The docs' first step: project_agent at project scope (read, no value).
			w.grant(t, agent, "project_agent", storage.Scope{ProjectID: w.project.ID})
			role, err := w.st.GetRoleByName(ctx, releaseRole)
			require.NoError(t, err)
			for _, k := range tc.grant {
				require.NoError(t, w.c.AssignMachineRole(ctx, agent.ID, role.ID, scopeOf(k), 0, false))
			}
			for _, k := range tc.revoke {
				if tc.revokeMisses {
					require.ErrorContains(t, w.c.RemoveMachineRole(ctx, agent.ID, role.ID, scopeOf(k), 0), "not assigned")
					continue
				}
				require.NoError(t, w.c.RemoveMachineRole(ctx, agent.ID, role.ID, scopeOf(k), 0))
			}

			valA, errA := w.c.GetSecretValue(machineCtx(agent), w.secret.ID)
			if tc.wantInEnvA {
				requireValueReleased(t, valA, errA)
			} else {
				requireValueWithheld(t, valA, errA, ErrSecretValueNotReleasedToAgent)
			}
			valB, errB := w.c.GetSecretValue(machineCtx(agent), secretB.ID)
			if tc.wantInEnvB {
				requireValueReleased(t, valB, errB)
			} else {
				requireValueWithheld(t, valB, errB, ErrSecretValueNotReleasedToAgent)
			}
		})
	}
}
