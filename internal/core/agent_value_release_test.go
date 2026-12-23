package core

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// agentReleaseWorld is a bootstrapped core with one project, one secret (one
// version, plaintext value) and helpers to make machine identities and grant
// them roles straight through storage (no grant-time refusal in the way, the
// shape of a grant written before ADR-061 A1 or by a widened role, #5811).
type agentReleaseWorld struct {
	c       *KeyorixCore
	st      *store.LocalStorage
	project *models.Project
	other   *models.Project
	secret  *models.SecretNode
	env     *models.Environment // the secret's environment
	envB    *models.Environment // another environment of the same project
}

const agentReleaseTestValue = "agent-release-s3cr3t"

func newAgentReleaseWorld(t *testing.T) *agentReleaseWorld {
	t.Helper()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	proj, err := st.CreateProject(ctx, &models.Project{Name: "agent-release"})
	require.NoError(t, err)
	other, err := st.CreateProject(ctx, &models.Project{Name: "agent-release-other"})
	require.NoError(t, err)
	env, err := st.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: proj.ID})
	require.NoError(t, err)
	envB, err := st.CreateEnvironment(ctx, &models.Environment{Name: "staging", ProjectID: proj.ID})
	require.NoError(t, err)
	secret, err := st.CreateSecret(ctx, &models.SecretNode{
		Name: "db-password", ProjectID: proj.ID, EnvironmentID: env.ID, Type: "password",
		IsSecret: true, Status: "active", Classification: "internal",
	})
	require.NoError(t, err)
	_, err = st.CreateSecretVersion(ctx, &models.SecretVersion{
		SecretNodeID: secret.ID, VersionNumber: 1, EncryptedValue: []byte(agentReleaseTestValue),
	})
	require.NoError(t, err)
	return &agentReleaseWorld{c: c, st: st, project: proj, other: other, secret: secret, env: env, envB: envB}
}

func (w *agentReleaseWorld) machine(t *testing.T, name, identityType string) *models.MachineIdentity {
	t.Helper()
	m, err := w.c.CreateMachineIdentity(context.Background(), w.project.ID, name, identityType, "", "", 0, 0)
	require.NoError(t, err)
	return m
}

func (w *agentReleaseWorld) grant(t *testing.T, m *models.MachineIdentity, roleName string, scope storage.Scope) {
	t.Helper()
	r, err := w.st.GetRoleByName(context.Background(), roleName)
	require.NoError(t, err, roleName)
	require.NoError(t, w.st.AssignMachineRole(context.Background(), m.ID, r.ID, scope), roleName)
}

// machineCtx is what server/middleware buildRequestContext and the gRPC
// interceptors put on a machine principal's context.
func machineCtx(m *models.MachineIdentity) context.Context {
	ctx := WithActorType(context.Background(), ActorTypeMachine)
	ctx = WithMachineActor(ctx, m.ID)
	return WithMachineIdentityType(ctx, m.IdentityType)
}

func (w *agentReleaseWorld) read(ctx context.Context) ([]byte, error) {
	return w.c.GetSecretValue(ctx, w.secret.ID)
}

func requireValueReleased(t *testing.T, val []byte, err error) {
	t.Helper()
	require.NoError(t, err)
	assert.Equal(t, agentReleaseTestValue, string(val))
}

func requireValueWithheld(t *testing.T, val []byte, err error, want error) {
	t.Helper()
	require.Error(t, err)
	assert.ErrorIs(t, err, want)
	assert.ErrorIs(t, err, ErrPermissionDenied, "every agent refusal is permission-class")
	assert.Empty(t, val, "no value on a refusal")
}

// TestAgentValueRelease_AdminRoleDoesNotBypass: an `agent` identity holding
// admin roles (written past the grant-time refusal, straight to storage) and a
// custom role with the ADR-084 bypass flag still gets no value: only the
// literal secrets.release_to_agent releases it (ADR-061 A1 §2 a).
func TestAgentValueRelease_AdminRoleDoesNotBypass(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)
	ctx := context.Background()
	agent := w.machine(t, "agent-admin", MachineTypeAgent)
	w.grant(t, agent, "project_agent", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, agent, "project_admin", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, agent, "admin", storage.Scope{})
	w.grant(t, agent, "system_admin", storage.Scope{})

	bypass, err := w.st.GetRoleByName(ctx, "project_admin")
	require.NoError(t, err)
	require.True(t, bypass.BypassesPermissionChecks, "premise: project_admin carries the bypass flag")

	val, err := w.read(machineCtx(agent))
	requireValueWithheld(t, val, err, ErrSecretValueNotReleasedToAgent)

	// The same grants on a `service` identity release the value: the refusal is
	// the agent rule, not a broken fixture.
	svc := w.machine(t, "svc-admin", MachineTypeService)
	w.grant(t, svc, "project_admin", storage.Scope{ProjectID: w.project.ID})
	val, err = w.read(machineCtx(svc))
	requireValueReleased(t, val, err)
}

// TestAgentValueRelease_AbsentRefused pins the refusal's wire shape: the code,
// the message, the audit reason and the details PR 4 (keyorix-mcp) mirrors.
func TestAgentValueRelease_AbsentRefused(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)
	agent := w.machine(t, "agent-reader", MachineTypeAgent)
	w.grant(t, agent, "project_agent", storage.Scope{ProjectID: w.project.ID})

	val, err := w.read(machineCtx(agent))
	requireValueWithheld(t, val, err, ErrSecretValueNotReleasedToAgent)

	refusal, ok := ClassifySecretReadRefusal(err)
	require.True(t, ok)
	assert.Equal(t, SecretReadRefusalDenied, refusal.Kind)
	assert.Equal(t, "SecretValueNotReleasedToAgent", refusal.Code)
	assert.Equal(t, "This secret's value is not released to agent identities.", refusal.Message)
	require.NotNil(t, refusal.AgentRelease)
	d := *refusal.AgentRelease
	assert.Equal(t, "agent-reader", d.Identity)
	assert.Equal(t, "agent-release", d.Project)
	assert.Equal(t, "production", d.Environment)
	assert.Equal(t, "project_agent_static_values", d.RequiredRole)
	assert.Equal(t, "db-password", d.Secret.Name)
	assert.Equal(t, "password", d.Secret.Type)
	assert.Equal(t, "internal", d.Secret.Classification)
	assert.Equal(t, 1, d.Secret.Version)
	assert.Equal(t, SecretReadDeniedAgentNotReleased, ClassifySecretReadDenial(err))
	assert.Equal(t, "agent_value_not_released", string(SecretReadDeniedAgentNotReleased))

	// A refusal spends no read: max_reads is charged only after every guard.
	ctx := context.Background()
	maxReads := 1
	matched, err := w.st.UpdateSecretFields(ctx, w.secret.ID, storage.SecretFieldUpdate{SetMaxReads: true, MaxReads: &maxReads})
	require.NoError(t, err)
	require.True(t, matched)
	for range 3 {
		_, err := w.read(machineCtx(agent))
		require.ErrorIs(t, err, ErrSecretValueNotReleasedToAgent)
	}
	after, err := w.st.GetSecret(ctx, w.secret.ID)
	require.NoError(t, err)
	assert.Equal(t, 0, after.ReadCount, "a refused agent read is not charged against max_reads")
	w.grant(t, agent, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID})
	val, err = w.read(machineCtx(agent))
	requireValueReleased(t, val, err)
}

// TestAgentValueRelease_GrantedAtScope: the release grant at the secret's
// project releases the value and marks the read audit row; the same grant in
// another project does not.
func TestAgentValueRelease_GrantedAtScope(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)

	elsewhere := w.machine(t, "agent-elsewhere", MachineTypeAgent)
	w.grant(t, elsewhere, "project_agent", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, elsewhere, "project_agent_static_values", storage.Scope{ProjectID: w.other.ID})
	val, err := w.read(machineCtx(elsewhere))
	requireValueWithheld(t, val, err, ErrSecretValueNotReleasedToAgent)

	agent := w.machine(t, "agent-released", MachineTypeAgent)
	w.grant(t, agent, "project_agent", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, agent, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID})
	val, err = w.read(machineCtx(agent))
	requireValueReleased(t, val, err)

	// Environment scope: the grant at the secret's environment releases it, the
	// grant at another environment of the same project does not.
	envAgent := w.machine(t, "agent-env", MachineTypeAgent)
	w.grant(t, envAgent, "project_agent", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, envAgent, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID, EnvironmentID: w.envB.ID})
	val, err = w.read(machineCtx(envAgent))
	requireValueWithheld(t, val, err, ErrSecretValueNotReleasedToAgent)
	w.grant(t, envAgent, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID, EnvironmentID: w.env.ID})
	val, err = w.read(machineCtx(envAgent))
	requireValueReleased(t, val, err)
}

// TestAgentValueRelease_RevokedTakesEffectNextRead: removing the release grant
// refuses the very next read (the role set is not cached).
func TestAgentValueRelease_RevokedTakesEffectNextRead(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)
	ctx := context.Background()
	agent := w.machine(t, "agent-revoked", MachineTypeAgent)
	w.grant(t, agent, "project_agent", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, agent, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID})
	val, err := w.read(machineCtx(agent))
	requireValueReleased(t, val, err)

	r, err := w.st.GetRoleByName(ctx, "project_agent_static_values")
	require.NoError(t, err)
	require.NoError(t, w.c.RemoveMachineRole(ctx, agent.ID, r.ID, Scope{ProjectID: w.project.ID}, 0))
	val, err = w.read(machineCtx(agent))
	requireValueWithheld(t, val, err, ErrSecretValueNotReleasedToAgent)
}

// TestAgentValueRelease_RestrictedStillGated: the release grant does not lift
// the classification gate; its refusal fires first (the agent gate runs after it).
func TestAgentValueRelease_RestrictedStillGated(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)
	w.c.SetClassificationRestrictedRequiresApproval(true)
	restricted := ClassificationRestricted
	matched, err := w.st.UpdateSecretFields(context.Background(), w.secret.ID, storage.SecretFieldUpdate{Classification: &restricted})
	require.NoError(t, err)
	require.True(t, matched)

	released := w.machine(t, "agent-restricted", MachineTypeAgent)
	w.grant(t, released, "project_agent", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, released, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID})
	unreleased := w.machine(t, "agent-restricted-unreleased", MachineTypeAgent)
	w.grant(t, unreleased, "project_agent", storage.Scope{ProjectID: w.project.ID})

	for _, m := range []*models.MachineIdentity{released, unreleased} {
		val, err := w.read(machineCtx(m))
		require.Error(t, err, m.Name)
		assert.Empty(t, val)
		assert.Contains(t, err.Error(), "restricted", "%s: the classification refusal fires first", m.Name)
		assert.NotErrorIs(t, err, ErrSecretValueNotReleasedToAgent, m.Name)
	}
}

// TestAgentValueRelease_AuditDiff: a released agent read's secret.read row
// carries {"release":"agent_permission","client":...} after the detach the
// transports do (secrets_crud.go, secret_service.go); no other principal's does.
func TestAgentValueRelease_AuditDiff(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)
	agent := w.machine(t, "agent-audited", MachineTypeAgent)
	w.grant(t, agent, "project_agent", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, agent, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID})

	ctx := WithKeyorixClient(machineCtx(agent), "keyorix-mcp/0.1.0")
	val, err := w.read(ctx)
	requireValueReleased(t, val, err)
	require.NoError(t, w.c.LogSecretReadWithProject(DetachedAuditContext(ctx), 0, w.secret.ID, w.project.ID,
		"", w.secret.Name, "127.0.0.1", "test"))
	assert.Equal(t, []string{`{"client":"keyorix-mcp/0.1.0","release":"agent_permission"}`}, secretReadDiffs(t, w.c))
}

// A machine identity that may not read the secret at all gets the ordinary
// forbidden answer, never the release refusal (which would confirm the secret).
func TestAgentValueRelease_NonReaderGetsGenericRefusal(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)
	agent := w.machine(t, "agent-stranger", MachineTypeAgent)
	w.grant(t, agent, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID})
	w.grant(t, agent, "project_agent", storage.Scope{ProjectID: w.other.ID})

	val, err := w.read(machineCtx(agent))
	requireValueWithheld(t, val, err, ErrPermissionDenied)
	assert.NotErrorIs(t, err, ErrSecretValueNotReleasedToAgent)
	_, isRefusal := ClassifySecretReadRefusal(err)
	assert.False(t, isRefusal)
}

// TestAgentValueRelease_MissingIdentityTypeRefused: a context that names a
// machine actor but carries no identity type is refused for every machine,
// including an agent holding the release grant. It never reads as "not an agent".
func TestAgentValueRelease_MissingIdentityTypeRefused(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)
	agent := w.machine(t, "agent-untagged", MachineTypeAgent)
	w.grant(t, agent, "project_agent", storage.Scope{ProjectID: w.project.ID})
	svc := w.machine(t, "svc-untagged", MachineTypeService)
	w.grant(t, svc, "project_agent", storage.Scope{ProjectID: w.project.ID})

	for name, ctx := range map[string]context.Context{
		"agent, no type": WithMachineActor(WithActorType(context.Background(), ActorTypeMachine), agent.ID),
		"agent, empty type": WithMachineIdentityType(
			WithMachineActor(WithActorType(context.Background(), ActorTypeMachine), agent.ID), ""),
		"service, no type":             WithMachineActor(WithActorType(context.Background(), ActorTypeMachine), svc.ID),
		"machine actor type, no id":    WithActorType(context.Background(), ActorTypeMachine),
		"machine id, no actor type":    WithMachineActor(context.Background(), agent.ID),
		"detached machine id, no type": DetachedAuditContext(WithMachineActor(context.Background(), agent.ID)),
	} {
		t.Run(name, func(t *testing.T) {
			val, err := w.read(ctx)
			requireValueWithheld(t, val, err, errMachineIdentityTypeMissing)
			assert.Equal(t, SecretReadDeniedForbidden, ClassifySecretReadDenial(err))
		})
	}

	// Positive control: the same agent with the tag is refused for the release,
	// not for the missing tag, and is released once granted.
	val, err := w.read(machineCtx(agent))
	requireValueWithheld(t, val, err, ErrSecretValueNotReleasedToAgent)
	w.grant(t, agent, "project_agent_static_values", storage.Scope{ProjectID: w.project.ID})
	val, err = w.read(machineCtx(agent))
	requireValueReleased(t, val, err)
}

// TestAgentValueRelease_NonAgentUnchanged is the regression guard: a user (no
// machine actor) and every non-agent machine type read exactly as before, with
// no release grant and no audit marker.
func TestAgentValueRelease_NonAgentUnchanged(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)

	val, err := w.read(context.Background())
	requireValueReleased(t, val, err)

	for _, typ := range []string{MachineTypeService, MachineTypeCI, MachineTypeK8s} {
		m := w.machine(t, "m-"+typ, typ)
		w.grant(t, m, "project_agent", storage.Scope{ProjectID: w.project.ID})
		val, err := w.read(machineCtx(m))
		requireValueReleased(t, val, err)
		require.NoError(t, w.c.LogSecretReadWithProject(DetachedAuditContext(machineCtx(m)), 0, w.secret.ID,
			w.project.ID, "", w.secret.Name, "127.0.0.1", "test"))
	}
	require.NoError(t, w.c.LogSecretReadWithProject(DetachedAuditContext(context.Background()), 1, w.secret.ID,
		w.project.ID, "admin", w.secret.Name, "127.0.0.1", "test"))
	require.Equal(t, 4, countAuditEvents(t, w.c, "secret.read"), "premise: the read rows were written")
	for _, d := range secretReadDiffs(t, w.c) {
		assert.NotContains(t, d, agentReleaseMarker, "no marker on a non-agent read")
	}
}

// TestAgentValueRelease_McpClaimRequiresAgent: a value read carrying the
// keyorix-mcp client claim from anything but an `agent` identity is refused
// (ADR-061 A1 decision 6); another client claim changes nothing.
func TestAgentValueRelease_McpClaimRequiresAgent(t *testing.T) {
	t.Parallel()
	w := newAgentReleaseWorld(t)
	svc := w.machine(t, "svc-mcp", MachineTypeService)
	w.grant(t, svc, "project_agent", storage.Scope{ProjectID: w.project.ID})

	for name, ctx := range map[string]context.Context{
		"user":    WithKeyorixClient(context.Background(), "keyorix-mcp/0.1.0"),
		"service": WithKeyorixClient(machineCtx(svc), "keyorix-mcp"),
	} {
		t.Run(name, func(t *testing.T) {
			val, err := w.read(ctx)
			requireValueWithheld(t, val, err, ErrMcpRequiresAgentIdentity)
			refusal, ok := ClassifySecretReadRefusal(err)
			require.True(t, ok)
			assert.Equal(t, "McpRequiresAgentIdentity", refusal.Code)
			assert.Equal(t, "This token is not an agent identity; keyorix-mcp needs a machine identity of type agent.", refusal.Message)
			assert.Nil(t, refusal.AgentRelease)
			assert.Equal(t, SecretReadDeniedMcpRequiresAgent, ClassifySecretReadDenial(err))
		})
	}
	for _, claim := range []string{"keyorix-cli/1.0", "keyorix-mcpx", "my-keyorix-mcp"} {
		val, err := w.read(WithKeyorixClient(machineCtx(svc), claim))
		requireValueReleased(t, val, err)
	}
}

func secretReadDiffs(t *testing.T, c *KeyorixCore) []string {
	t.Helper()
	action := "secret.read"
	events, _, err := c.storage.GetAuditLogs(context.Background(), &storage.AuditFilter{Action: &action, Page: 1, PageSize: 100})
	require.NoError(t, err)
	var out []string
	for _, e := range events {
		if strings.TrimSpace(e.Diff) != "" {
			out = append(out, e.Diff)
		}
	}
	return out
}
