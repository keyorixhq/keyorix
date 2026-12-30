// agent_access.go — the read-only "what can I access" view of the calling agent
// identity (ADR-061 Amendment 1 §4, PR 5): which secret refs it may read (each
// marked released or not) and which dynamic configs it may lease from. Never a
// secret value, a version, or a lease credential: the view is built from
// secret metadata and config rows only. REST only (the ADR puts no RPC on it).
//
// Authority is derived from the agent's own grants with the same literal check
// the value-release and lease gates use (machineHoldsLiteralPermission): an
// admin role or the bypass flag widens nothing here either. A lookup failure
// fails the whole view; a partial list would read as "no access".
package core

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// agentAccessPageSize caps the secret refs listed per (project, environment);
// AgentAccess.Truncated says when a scope held more.
const agentAccessPageSize = 500

// ErrAgentAccessNotAgent: the access view was asked for by a principal that is
// not an `agent` machine identity.
var ErrAgentAccessNotAgent = newPermissionSentinel("the access view is for agent identities; this principal is not one")

// AgentAccess is the calling agent's view.
type AgentAccess struct {
	MachineIdentityID      uint                       `json:"machine_identity_id"`
	Secrets                []AgentAccessSecret        `json:"secrets"`
	DynamicConfigs         []AgentAccessDynamicConfig `json:"dynamic_configs"`
	LeaseDefaultTTLSeconds int                        `json:"lease_default_ttl_seconds"`
	LeaseMaxTTLSeconds     int                        `json:"lease_max_ttl_seconds"`
	// Truncated is true when some scope held more than agentAccessPageSize secrets.
	Truncated bool `json:"truncated"`
}

// AgentAccessSecret is one readable secret: its ref and whether its value is
// released to agents (secrets.release_to_agent at its scope). No value.
type AgentAccessSecret struct {
	Ref      string `json:"ref"`
	Type     string `json:"type"`
	Released bool   `json:"released"`
}

// AgentAccessDynamicConfig is one dynamic config the agent may lease from.
type AgentAccessDynamicConfig struct {
	Ref         string `json:"ref"`
	BackendType string `json:"backend_type"`
	Disabled    bool   `json:"disabled"`
}

type agentAccessScope struct {
	projectID, envID     uint
	projectName, envName string
}

// AgentAccess returns the calling agent's view. Errors: ErrAgentAccessNotAgent
// (any other principal), errMachineIdentityTypeMissing, or a lookup failure.
func (c *KeyorixCore) AgentAccess(ctx context.Context) (*AgentAccess, error) {
	caller, err := leaseCallerFromContext(ctx, 0)
	if err != nil {
		return nil, err
	}
	if !caller.agent {
		return nil, ErrAgentAccessNotAgent
	}
	scopes, err := c.agentAccessScopes(ctx, caller.machineID)
	if err != nil {
		return nil, err
	}
	out := &AgentAccess{
		MachineIdentityID: caller.machineID, Secrets: []AgentAccessSecret{}, DynamicConfigs: []AgentAccessDynamicConfig{},
		LeaseDefaultTTLSeconds: agentLeaseDefaultTTLSeconds, LeaseMaxTTLSeconds: agentLeaseMaxTTLSeconds,
	}
	for _, s := range scopes {
		if err := c.addAgentAccessAt(ctx, caller.machineID, s, out); err != nil {
			return nil, err
		}
	}
	c.auditMachineNameListing(ctx, machineNamesListedDetail{ // D-C: one row per view
		Action: machineNamesListedAgentAccess, Scopes: len(scopes),
		NamesReturned: len(out.Secrets) + len(out.DynamicConfigs), Truncated: out.Truncated,
	})
	return out, nil
}

func (c *KeyorixCore) addAgentAccessAt(ctx context.Context, machineID uint, s agentAccessScope, out *AgentAccess) error {
	scope := Scope{ProjectID: s.projectID, EnvironmentID: s.envID}
	held := map[string]bool{}
	for _, perm := range []string{permSecretsRead, permSecretsRelease, permDynamicLease} {
		ok, err := c.machineHoldsLiteralPermission(ctx, machineID, perm, scope)
		if err != nil {
			return err
		}
		held[perm] = ok
	}
	prefix := s.projectName + "/" + s.envName + "/"
	if held[permSecretsRead] {
		isSecret := true
		pid, eid := s.projectID, s.envID
		secrets, total, err := c.storage.ListSecrets(ctx, &storage.SecretFilter{
			ProjectID: &pid, EnvironmentID: &eid, IsSecret: &isSecret, PageSize: agentAccessPageSize,
		})
		if err != nil {
			return classifyReadError(err, "")
		}
		if total > int64(len(secrets)) {
			out.Truncated = true
		}
		for _, sn := range secrets {
			out.Secrets = append(out.Secrets, AgentAccessSecret{Ref: prefix + sn.Name, Type: sn.Type, Released: held[permSecretsRelease]})
		}
	}
	if held[permDynamicLease] {
		cfgs, err := c.storage.ListDynamicSecretConfigs(ctx, s.projectID, s.envID)
		if err != nil {
			return classifyReadError(err, "")
		}
		for _, cfg := range cfgs {
			if cfg.EnvironmentID != s.envID {
				continue
			}
			out.DynamicConfigs = append(out.DynamicConfigs, AgentAccessDynamicConfig{Ref: prefix + cfg.Name, BackendType: cfg.BackendType, Disabled: cfg.Disabled})
		}
	}
	return nil
}

// agentAccessScopes expands the machine's grant scopes to concrete live
// (project, environment) pairs: a project-wide grant covers each of the
// project's environments, a global one every project. Sorted, no duplicates.
func (c *KeyorixCore) agentAccessScopes(ctx context.Context, machineID uint) ([]agentAccessScope, error) {
	grants, err := c.storage.GetMachineRoleScopes(ctx, machineID)
	if err != nil {
		return nil, classifyReadError(err, "")
	}
	if len(grants) == 0 {
		return nil, nil
	}
	projects, err := c.storage.ListProjects(ctx)
	if err != nil {
		return nil, classifyReadError(err, "")
	}
	byID := make(map[uint]*models.Project, len(projects))
	for _, p := range projects {
		byID[p.ID] = p
	}
	envCache := map[uint][]*models.Environment{}
	envsOf := func(pid uint) ([]*models.Environment, error) {
		if envs, ok := envCache[pid]; ok {
			return envs, nil
		}
		envs, err := c.storage.ListEnvironmentsByProject(ctx, pid)
		if err != nil {
			return nil, classifyReadError(err, "")
		}
		envCache[pid] = envs
		return envs, nil
	}
	seen := map[[2]uint]agentAccessScope{}
	add := func(p *models.Project, envID uint) error {
		envs, err := envsOf(p.ID)
		if err != nil {
			return err
		}
		for _, e := range envs {
			if envID == 0 || e.ID == envID {
				seen[[2]uint{p.ID, e.ID}] = agentAccessScope{projectID: p.ID, envID: e.ID, projectName: p.Name, envName: e.Name}
			}
		}
		return nil
	}
	for _, g := range grants {
		targets := projects
		if g.ProjectID != 0 {
			p, ok := byID[g.ProjectID]
			if !ok {
				continue // a grant on a deleted project reaches nothing
			}
			targets = []*models.Project{p}
		}
		for _, p := range targets {
			if err := add(p, g.EnvironmentID); err != nil {
				return nil, err
			}
		}
	}
	out := make([]agentAccessScope, 0, len(seen))
	for _, s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].projectName != out[j].projectName {
			return out[i].projectName < out[j].projectName
		}
		return out[i].envName < out[j].envName
	})
	return out, nil
}

// Name-listing audit: one audit row per name-listing call by a
// machine identity (FABLE-INFOSEC-MCP-1 D-C, owner decision 2026-12-25).
//
// A machine identity that lists secret names (REST GET /api/v1/secrets and gRPC
// ListSecrets through ListSecretsInScope, and an agent's access view through
// AgentAccess) learns which secrets exist without reading a value, so no
// secret.read row records it. Steered by an LLM (keyorix-mcp), such a listing is
// the reconnaissance step before value reads. Each call now writes one
// machine_identity.names_listed row: the identity (MachineIdentityID, stamped by
// emitAudit from the request context), the scope, how many names the response
// carried, whether it was cut, and the client claim. The row never carries a
// name, a search term or a value. A user's listing is unchanged (no row).
//
// Best-effort like the share-list summary row (share_list_elevation_audit.go):
// the list has already been built, and a listing changes no state.

// EventMachineNamesListed is the event type of the one row a machine identity's
// name-listing call writes.
const EventMachineNamesListed = "machine_identity.names_listed"

// Actions a machine_identity.names_listed row names.
const (
	machineNamesListedSecrets        = "list_secrets"
	machineNamesListedAgentAccess    = "agent_access"
	machineNamesListedDynamicConfigs = "list_dynamic_configs"
	machineNamesListedProjectDrift   = "project_drift"
)

// machineNamesListedDetail is the row's structured payload. Counts and ids only.
type machineNamesListedDetail struct {
	Action        string `json:"action"`
	IdentityType  string `json:"identity_type,omitempty"`
	ProjectID     uint   `json:"project_id,omitempty"`
	EnvironmentID uint   `json:"environment_id,omitempty"`
	// Scopes is the number of (project, environment) pairs an agent access view covered.
	Scopes        int    `json:"scopes,omitempty"`
	NamesReturned int    `json:"names_returned"`
	Truncated     bool   `json:"truncated"`
	Client        string `json:"client,omitempty"`
}

// auditMachineNameListing writes the one names_listed row for a listing call when
// the caller is a machine identity; for any other caller it writes nothing.
func (c *KeyorixCore) auditMachineNameListing(ctx context.Context, d machineNamesListedDetail) {
	machineID, ok := machineActorFromContext(ctx)
	if !ok {
		return
	}
	d.IdentityType, _ = machineIdentityTypeFromContext(ctx)
	d.Client = keyorixClientFromContext(ctx)
	detail, _ := json.Marshal(d)
	scope := "all granted scopes"
	if d.ProjectID != 0 {
		scope = fmt.Sprintf("project %d, environment %d (0 = all)", d.ProjectID, d.EnvironmentID)
	}
	desc := fmt.Sprintf("machine identity %d listed %d name(s) (%s, %s)", machineID, d.NamesReturned, d.Action, scope)
	var projectID *uint
	if d.ProjectID != 0 {
		p := d.ProjectID
		projectID = &p
	}
	// The row is attributed to the machine (emitAudit stamps MachineIdentityID for a
	// machine-typed event); tag the type here so the attribution never depends on
	// the transport having tagged it.
	ctx = WithActorType(ctx, ActorTypeMachine)
	// audit-best-effort: read-access record, no state change (D-C listing row)
	c.writeAuditEventDiff(ctx, EventMachineNamesListed, nil, nil, projectID, "", desc, string(detail))
}
