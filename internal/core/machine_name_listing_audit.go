// machine_name_listing_audit.go — one audit row per name-listing call by a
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
package core

import (
	"context"
	"encoding/json"
	"fmt"
)

// EventMachineNamesListed is the event type of the one row a machine identity's
// name-listing call writes.
const EventMachineNamesListed = "machine_identity.names_listed"

// Actions a machine_identity.names_listed row names.
const (
	machineNamesListedSecrets     = "list_secrets"
	machineNamesListedAgentAccess = "agent_access"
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
