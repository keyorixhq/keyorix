// agent_value_release.go — the agent value-release gate (ADR-061 Amendment 1
// §2, PR 3 of the chain in §7).
//
// A machine identity of type `agent` receives a static secret's value only if
// a role granted to it at the secret's scope lists `secrets.release_to_agent`
// (next to `secrets.read`). The check is literal: it reads the identity's
// machine_identity_roles through ResolveMachinePermissionAt, which matches the
// permission name exactly and never reads the ADR-084 bypass flag, so no admin
// role, wildcard or role tier answers it (§2 a). The grant-time refusal of an
// admin role for an agent (§2 b) is requireAgentRoleNotAdministrative.
//
// The gate sits in enforceSecretReadGuardsWith, the guard bundle every
// value-read path passes, after the classification gate and before the
// schedule (which stays last, INV-CORE-value-read-schedule-before-version).
// readVersionValue charges max_reads only after the guards pass, so a refused
// read spends no read.
//
// How the principal reaches core. The transports tag the request context with
// the machine identity's type (WithMachineIdentityType) where they already tag
// the machine actor: server/middleware buildRequestContext and the gRPC auth
// interceptors. The tag is never defaulted: a context that names a machine
// actor but carries no identity type is refused (fail closed), so a transport
// that forgets the tag cannot release a value to an agent.
//
// The keyorix-mcp client claim (KeyorixClientHeader). A value read that
// carries it from a principal that is not an `agent` identity is refused with
// ErrMcpRequiresAgentIdentity (§2, decision 6): a CI token or a personal token
// pasted into an MCP config. The header is a client claim; dropping it is
// residual risk R1 (§8), so the claim can only narrow, never widen, a read.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// KeyorixClientHeader is the request header keyorix-mcp sets to
// "keyorix-mcp/<version>" (ADR-061 A1 §3). Client-asserted: it only ever adds a
// refusal, it never releases anything.
const KeyorixClientHeader = "X-Keyorix-Client"

// AgentPolicyHeader marks a value-read response from a server that enforces the
// agent release policy. keyorix-mcp withholds a value whose response lacks it
// (a server older than A1 would release every value).
const AgentPolicyHeader = "X-Keyorix-Agent-Policy"

// mcpClientPrefix is the product token of keyorix-mcp's client claim.
const mcpClientPrefix = "keyorix-mcp"

// Stable wire codes of the two agent refusals (REST `error`, gRPC ErrorInfo
// Reason). API contract: keyorix-mcp maps them to fixed text.
const (
	SecretReadRefusalCodeNotReleasedToAgent = "SecretValueNotReleasedToAgent"
	SecretReadRefusalCodeMcpRequiresAgent   = "McpRequiresAgentIdentity"
	secretValueNotReleasedToAgentMessage    = "This secret's value is not released to agent identities."
	mcpRequiresAgentIdentityMessage         = "This token is not an agent identity; keyorix-mcp needs a machine identity of type agent."
	agentReleaseMarker                      = "agent_permission"
	maxKeyorixClientRunes                   = 128
	agentRefusalRequiredRole                = roleProjectAgentStaticValues
)

var (
	// ErrSecretValueNotReleasedToAgent: an `agent` identity that may read the
	// secret holds no role listing secrets.release_to_agent at its scope.
	ErrSecretValueNotReleasedToAgent = newPermissionSentinel("secret value is not released to agent identities")
	// ErrMcpRequiresAgentIdentity: a value read carrying the keyorix-mcp client
	// claim from a principal that is not an `agent` identity.
	ErrMcpRequiresAgentIdentity = newPermissionSentinel("keyorix-mcp requires an agent identity")
	// errMachineIdentityTypeMissing: a machine principal whose context carries
	// no identity type. Never read as "not an agent".
	errMachineIdentityTypeMissing = newPermissionSentinel("permission denied: the request carries no machine identity type")
)

type machineIdentityTypeKey struct{}

type keyorixClientKey struct{}

// WithMachineIdentityType tags ctx with the authenticated machine identity's
// type (ci, k8s, service, agent, ...). The transports set it next to
// WithMachineActor; the value-read gate refuses a machine actor without it.
func WithMachineIdentityType(ctx context.Context, identityType string) context.Context {
	return context.WithValue(ctx, machineIdentityTypeKey{}, identityType)
}

// machineIdentityTypeFromContext returns the tagged type and whether a
// non-empty one is present.
func machineIdentityTypeFromContext(ctx context.Context) (string, bool) {
	t, ok := ctx.Value(machineIdentityTypeKey{}).(string)
	return t, ok && t != ""
}

// WithKeyorixClient tags ctx with the client claim of KeyorixClientHeader
// (sanitized, capped). An empty claim leaves ctx untouched.
func WithKeyorixClient(ctx context.Context, claim string) context.Context {
	claim = strings.TrimSpace(sanitizeAuditText(claim))
	if r := []rune(claim); len(r) > maxKeyorixClientRunes {
		claim = string(r[:maxKeyorixClientRunes])
	}
	if claim == "" {
		return ctx
	}
	return context.WithValue(ctx, keyorixClientKey{}, claim)
}

func keyorixClientFromContext(ctx context.Context) string {
	s, _ := ctx.Value(keyorixClientKey{}).(string)
	return s
}

// isMcpClientClaim reports whether the claim is keyorix-mcp's
// ("keyorix-mcp" or "keyorix-mcp/<version>").
func isMcpClientClaim(claim string) bool {
	return claim == mcpClientPrefix || strings.HasPrefix(claim, mcpClientPrefix+"/")
}

// AgentValueRefusalSecret is the secret metadata an agent refusal carries: what
// secrets.read already lets the caller list, never a value.
type AgentValueRefusalSecret struct {
	Name           string     `json:"name"`
	Type           string     `json:"type"`
	Classification string     `json:"classification"`
	Version        int        `json:"version,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

// AgentValueRefusalDetails is the `details` of a SecretValueNotReleasedToAgent
// refusal (ADR-061 A1 §3). Built only after the caller's secrets.read on the
// secret is established, so it tells the caller nothing it could not list.
type AgentValueRefusalDetails struct {
	Identity     string                  `json:"identity"`
	Project      string                  `json:"project"`
	Environment  string                  `json:"environment"`
	RequiredRole string                  `json:"required_role"`
	Secret       AgentValueRefusalSecret `json:"secret"`
}

// agentValueNotReleasedError carries the refusal details; it matches
// ErrSecretValueNotReleasedToAgent (and so ErrPermissionDenied).
type agentValueNotReleasedError struct {
	details AgentValueRefusalDetails
}

func (e *agentValueNotReleasedError) Error() string {
	return ErrSecretValueNotReleasedToAgent.Error()
}
func (e *agentValueNotReleasedError) Unwrap() error { return ErrSecretValueNotReleasedToAgent }

// requireAgentValueRelease is the release gate (see the file comment). nil for
// a user or an internal call with no machine actor, and for a machine identity
// of any type other than `agent` (unless it carries the keyorix-mcp claim).
func (c *KeyorixCore) requireAgentValueRelease(ctx context.Context, secret *models.SecretNode) error {
	machineID, isMachine := machineActorFromContext(ctx)
	if !isMachine {
		if actorTypeFromContext(ctx) == ActorTypeMachine {
			// A machine actor that does not say which machine: nothing to
			// check the release against.
			return errMachineIdentityTypeMissing
		}
		if isMcpClientClaim(keyorixClientFromContext(ctx)) {
			return ErrMcpRequiresAgentIdentity
		}
		return nil
	}
	identityType, ok := machineIdentityTypeFromContext(ctx)
	if !ok {
		return errMachineIdentityTypeMissing
	}
	if identityType != MachineTypeAgent {
		if isMcpClientClaim(keyorixClientFromContext(ctx)) {
			return ErrMcpRequiresAgentIdentity
		}
		return nil
	}
	scope := Scope{ProjectID: secret.ProjectID, EnvironmentID: secret.EnvironmentID}
	readable, err := c.machineHoldsLiteralPermission(ctx, machineID, permSecretsRead, scope)
	if err != nil {
		return err
	}
	if !readable {
		// Not a reader: the same refusal as any other forbidden read, never
		// the release refusal (which would confirm the secret exists).
		return markPermissionDenied(errors.New(errAccessDeniedText))
	}
	released, err := c.machineHoldsLiteralPermission(ctx, machineID, permSecretsRelease, scope)
	if err != nil {
		return err
	}
	if !released {
		return &agentValueNotReleasedError{details: c.agentValueRefusalDetails(ctx, machineID, secret)}
	}
	return nil
}

// errAccessDeniedText is the forbidden text the read paths already answer.
const errAccessDeniedText = "access denied"

// machineHoldsLiteralPermission reports whether a role granted to the machine
// at scope lists permission by name. It reads machine_identity_roles directly
// (no PAT check, no bypass flag, no wildcard): the literal check of §2 a. A
// storage failure or a nil result is returned as an error (fail closed).
func (c *KeyorixCore) machineHoldsLiteralPermission(ctx context.Context, machineID uint, permission string, scope Scope) (bool, error) {
	r, err := c.storage.ResolveMachinePermissionAt(ctx, machineID, scope, permission)
	if err != nil {
		return false, err
	}
	if r == nil {
		return false, errNoPrincipalPermission
	}
	return len(r.RoleIDs) > 0 && r.HasPermission, nil
}

// agentValueRefusalDetails fills the refusal's details. Best-effort: a lookup
// that fails leaves its field empty; the refusal stands either way.
func (c *KeyorixCore) agentValueRefusalDetails(ctx context.Context, machineID uint, secret *models.SecretNode) AgentValueRefusalDetails {
	d := AgentValueRefusalDetails{
		RequiredRole: agentRefusalRequiredRole,
		Secret: AgentValueRefusalSecret{
			Name: secret.Name, Type: secret.Type, Classification: secret.Classification,
			UpdatedAt: secret.UpdatedAt, ExpiresAt: secret.Expiration,
		},
	}
	if m, err := c.storage.GetMachineIdentity(ctx, machineID); err == nil && m != nil {
		d.Identity = m.Name
	}
	if p, err := c.storage.GetProject(ctx, secret.ProjectID); err == nil && p != nil {
		d.Project = p.Name
	}
	if e, err := c.storage.GetEnvironment(ctx, secret.EnvironmentID); err == nil && e != nil {
		d.Environment = e.Name
	}
	if v, err := c.storage.GetLatestSecretVersion(ctx, secret.ID); err == nil && v != nil {
		d.Secret.Version = v.VersionNumber
	}
	return d
}

// AgentValueRefusalDetailsOf returns the details of a SecretValueNotReleasedToAgent
// refusal, or false for any other error.
func AgentValueRefusalDetailsOf(err error) (AgentValueRefusalDetails, bool) {
	if e, ok := errors.AsType[*agentValueNotReleasedError](err); ok {
		return e.details, true
	}
	return AgentValueRefusalDetails{}, false
}

// classifyAgentValueRefusal is ClassifySecretReadRefusal's branch for the two
// agent refusals: permission-class (REST 403, gRPC PermissionDenied).
func classifyAgentValueRefusal(err error) (SecretReadRefusal, bool) {
	switch {
	case errors.Is(err, ErrSecretValueNotReleasedToAgent):
		out := SecretReadRefusal{Kind: SecretReadRefusalDenied, Code: SecretReadRefusalCodeNotReleasedToAgent,
			Message: secretValueNotReleasedToAgentMessage}
		if d, ok := AgentValueRefusalDetailsOf(err); ok {
			out.AgentRelease = &d
		}
		return out, true
	case errors.Is(err, ErrMcpRequiresAgentIdentity):
		return SecretReadRefusal{Kind: SecretReadRefusalDenied, Code: SecretReadRefusalCodeMcpRequiresAgent,
			Message: mcpRequiresAgentIdentityMessage}, true
	}
	return SecretReadRefusal{}, false
}

// agentReleaseAuditDiff is the Diff of a released read by an `agent` identity
// (ADR-061 A1 §2 audit table), "" for every other principal.
func agentReleaseAuditDiff(ctx context.Context) string {
	if _, isMachine := machineActorFromContext(ctx); !isMachine {
		return ""
	}
	if t, ok := machineIdentityTypeFromContext(ctx); !ok || t != MachineTypeAgent {
		return ""
	}
	b, err := json.Marshal(map[string]string{"release": agentReleaseMarker, "client": keyorixClientFromContext(ctx)})
	if err != nil {
		log.Printf("agent release audit diff: %v", err)
		return ""
	}
	return string(b)
}
