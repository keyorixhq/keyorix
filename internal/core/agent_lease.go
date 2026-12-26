// agent_lease.go — dynamic leases for agents (ADR-061 Amendment 1 §4, PR 5 of
// the chain in §7): issue by reference, revoke-own, the agent TTL, no renew.
//
// Who issued a lease is recorded on the lease (IssuedByUserID /
// IssuedByMachineIdentityID) from the request context, on every issue path.
// The by-reference issue checks the caller's own authority at the config's
// scope before it looks the config up, so a caller who may not lease there
// learns nothing about which configs exist (ADR-096). For an `agent` identity
// the only authority is a role that lists dynamic_secrets.lease, checked
// literally (machineHoldsLiteralPermission: no bypass flag, no wildcard, and no
// secrets.write alternative); every other principal keeps what it had
// (dynamic_secrets.lease or secrets.write). A lookup failure refuses.
package core

import (
	"context"
	"errors"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The agent lease TTL (ADR-061 A1 §4, decision 4): fixed constants, not config
// keys. The config and install ceilings in dynamicTTL still apply on top.
const (
	agentLeaseDefaultTTLSeconds = 900
	agentLeaseMaxTTLSeconds     = 3600
)

var (
	// ErrLeaseNotOwn: revoke-own of a lease the caller did not issue (or one that
	// predates the issuer columns and so has no recorded issuer).
	ErrLeaseNotOwn = newPermissionSentinel("this lease was issued by another identity; an agent identity can revoke only the leases it issued")
	// ErrAgentLeaseRenewRefused: an agent identity asked to renew a lease.
	ErrAgentLeaseRenewRefused = newPermissionSentinel("an agent identity cannot renew a lease; issue a new one")
)

// leaseCaller is the principal of a lease operation, read from the request
// context the transports tag (WithMachineActor, WithMachineIdentityType).
type leaseCaller struct {
	userID    uint
	machineID uint
	isMachine bool
	agent     bool
}

// leaseCallerFromContext returns the caller. A machine actor without its id or
// identity type is refused (fail closed), as in the value-release gate.
func leaseCallerFromContext(ctx context.Context, userID uint) (leaseCaller, error) {
	machineID, isMachine := machineActorFromContext(ctx)
	if !isMachine {
		if actorTypeFromContext(ctx) == ActorTypeMachine {
			return leaseCaller{}, errMachineIdentityTypeMissing
		}
		return leaseCaller{userID: userID}, nil
	}
	t, ok := machineIdentityTypeFromContext(ctx)
	if !ok {
		return leaseCaller{}, errMachineIdentityTypeMissing
	}
	return leaseCaller{machineID: machineID, isMachine: true, agent: t == MachineTypeAgent}, nil
}

// leaseIssuerFromContext is the caller as the revoke and renew paths read it.
// Unlike leaseCallerFromContext it never refuses: those paths' own authority was
// checked by their transport, and a machine actor whose identity type is missing
// is still read by id. It is an agent only when the type says so. IssueLease uses
// the strict leaseCallerFromContext.
func leaseIssuerFromContext(ctx context.Context, userID uint) leaseCaller {
	if machineID, ok := machineActorFromContext(ctx); ok {
		t, _ := machineIdentityTypeFromContext(ctx)
		return leaseCaller{machineID: machineID, isMachine: true, agent: t == MachineTypeAgent}
	}
	return leaseCaller{userID: userID}
}

// issuerColumns are the lease's issuer fields for this caller.
func (lc leaseCaller) issuerColumns() (user, machine *uint) {
	if lc.isMachine {
		id := lc.machineID
		return nil, &id
	}
	if lc.userID != 0 {
		id := lc.userID
		return &id, nil
	}
	return nil, nil
}

// owns reports whether the caller issued the lease. A lease with no recorded
// issuer is nobody's.
func (lc leaseCaller) owns(l *models.DynamicSecretLease) bool {
	if lc.isMachine {
		return l.IssuedByMachineIdentityID != nil && *l.IssuedByMachineIdentityID == lc.machineID
	}
	return lc.userID != 0 && l.IssuedByUserID != nil && *l.IssuedByUserID == lc.userID
}

// agentLeaseTTLSeconds applies the agent default and ceiling to a request.
func agentLeaseTTLSeconds(requested int) int {
	switch {
	case requested <= 0:
		return agentLeaseDefaultTTLSeconds
	case requested > agentLeaseMaxTTLSeconds:
		return agentLeaseMaxTTLSeconds
	}
	return requested
}

// AuthorizeLeaseRef checks that the caller may issue a lease from the config
// ref ("project/environment/config-name") names, before anything about the
// config itself is looked up, and returns the scope. Errors:
// ErrSecretRefInvalid and ErrValidation (malformed ref), ErrPermissionDenied (no authority, or
// no such project or environment: the same answer, ADR-096),
// ErrMcpRequiresAgentIdentity, or a lookup fault (refuse; never "allowed").
// The REST handler calls it to run the project MFA verdict on the scope
// before IssueLeaseByRef, which checks it again.
func (c *KeyorixCore) AuthorizeLeaseRef(ctx context.Context, ref string, userID uint) (Scope, error) {
	scope, _, err := c.authorizeLeaseRef(ctx, ref, userID)
	return scope, err
}

func (c *KeyorixCore) authorizeLeaseRef(ctx context.Context, ref string, userID uint) (Scope, string, error) {
	caller, err := leaseCallerFromContext(ctx, userID)
	if err != nil {
		return Scope{}, "", err
	}
	projectName, envName, cfgName, err := ParseSecretRef(ref)
	if err != nil {
		return Scope{}, "", refuseAs(ErrValidation, err)
	}
	scope, err := c.resolveProjectEnvironmentByName(ctx, projectName, envName)
	if errors.Is(err, ErrSecretRefNotFound) {
		return Scope{}, "", markPermissionDenied(errors.New(errAccessDeniedText))
	}
	if err != nil {
		return Scope{}, "", err
	}
	if err := c.requireLeaseIssueAuthority(ctx, caller, scope); err != nil {
		return Scope{}, "", err
	}
	return scope, cfgName, nil
}

// IssueLeaseByRef issues a lease from the config named by ref, after
// AuthorizeLeaseRef's check. A config not found at an authorized scope is
// ErrDynamicSecretNotFound; then IssueLease's errors.
func (c *KeyorixCore) IssueLeaseByRef(ctx context.Context, ref string, ttlSeconds int, userID uint) (*IssuedLease, error) {
	scope, cfgName, err := c.authorizeLeaseRef(ctx, ref, userID)
	if err != nil {
		return nil, err
	}
	cfgs, err := c.storage.ListDynamicSecretConfigs(ctx, scope.ProjectID, scope.EnvironmentID)
	if err != nil {
		return nil, classifyReadError(err, "")
	}
	var match []*models.DynamicSecretConfig
	for _, cfg := range cfgs {
		if cfg.Name == cfgName && cfg.EnvironmentID == scope.EnvironmentID {
			match = append(match, cfg)
		}
	}
	switch len(match) {
	case 0:
		return nil, refuseAs(ErrDynamicSecretNotFound, errors.New("dynamic-secret config not found"))
	case 1:
		return c.IssueLease(ctx, match[0].ID, ttlSeconds, userID)
	}
	// uniq_dynamic_secret_configs_project_env_name makes this unreachable; kept so
	// a duplicate can never pick one config at random.
	return nil, dynamicPreconditionf("more than one dynamic-secret config is named %q in this environment; rename one of them", cfgName)
}

// requireLeaseIssueAuthority is the by-reference route's ceiling, derived from
// the caller's own grants at scope. Any lookup error refuses.
func (c *KeyorixCore) requireLeaseIssueAuthority(ctx context.Context, caller leaseCaller, scope Scope) error {
	if err := c.requireAgentLeaseRules(ctx, caller, scope); err != nil {
		return err
	}
	if caller.agent {
		return nil
	}
	kind, id := ActorTypeUser, caller.userID
	if caller.isMachine {
		kind, id = ActorTypeMachine, caller.machineID
	}
	for _, perm := range []string{permDynamicLease, permSecretsWrite} {
		ok, err := c.AuthorizePrincipal(ctx, kind, id, perm, scope)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return markPermissionDenied(errors.New(errAccessDeniedText))
}

// requireAgentLeaseRules is the agent and MCP half of the lease authority, shared
// by the by-reference route and IssueLease (so the by-id REST route and gRPC get
// it too; owner decision 2026-12-25). An `agent` identity needs a role listing
// dynamic_secrets.lease at scope, checked literally; a non-agent caller carrying
// the keyorix-mcp client claim is refused. Any other caller passes here and is
// held to its own authority by its transport.
func (c *KeyorixCore) requireAgentLeaseRules(ctx context.Context, caller leaseCaller, scope Scope) error {
	if caller.agent {
		ok, err := c.machineHoldsLiteralPermission(ctx, caller.machineID, permDynamicLease, scope)
		if err != nil {
			return err
		}
		if !ok {
			return permissionDeniedf("this agent identity holds no role listing %s at this scope; grant %s", permDynamicLease, roleProjectAgent)
		}
		return nil
	}
	if isMcpClientClaim(keyorixClientFromContext(ctx)) {
		return ErrMcpRequiresAgentIdentity
	}
	return nil
}

// resolveProjectEnvironmentByName finds the live project and environment a
// reference names. ErrSecretRefNotFound when either is missing; a read fault is
// ErrStorageReadUnavailable, never "not found".
func (c *KeyorixCore) resolveProjectEnvironmentByName(ctx context.Context, projectName, envName string) (Scope, error) {
	projects, err := c.storage.ListProjects(ctx)
	if err != nil {
		return Scope{}, classifyReadError(err, ErrSecretRefNotFound.Error())
	}
	var s Scope
	for _, p := range projects {
		if p.Name == projectName {
			s.ProjectID = p.ID
			break
		}
	}
	if s.ProjectID == 0 {
		return Scope{}, ErrSecretRefNotFound
	}
	envs, err := c.storage.ListEnvironmentsByProject(ctx, s.ProjectID)
	if err != nil {
		return Scope{}, classifyReadError(err, ErrSecretRefNotFound.Error())
	}
	for _, e := range envs {
		if e.Name == envName {
			s.EnvironmentID = e.ID
			break
		}
	}
	if s.EnvironmentID == 0 {
		return Scope{}, ErrSecretRefNotFound
	}
	return s, nil
}

// RevokeOwnLease revokes a lease the caller issued, nothing else (ADR-061 A1
// §4, keyorix_revoke_lease). The lease id is the authority: it is a random
// token returned only to its issuer, and the issuer columns must name the
// caller. A lease the caller did not issue, or an unknown id, is ErrLeaseNotOwn.
func (c *KeyorixCore) RevokeOwnLease(ctx context.Context, leaseID string, userID uint) error {
	caller, err := leaseCallerFromContext(ctx, userID)
	if err != nil {
		return err
	}
	lease, err := c.storage.GetDynamicSecretLease(ctx, leaseID)
	if err != nil {
		err = classifyReadErrorAs(err, ErrDynamicSecretNotFound, "lease not found")
		if errors.Is(err, ErrDynamicSecretNotFound) {
			return ErrLeaseNotOwn // an unknown id answers as another's lease (ADR-096)
		}
		return err
	}
	if !caller.owns(lease) {
		return ErrLeaseNotOwn
	}
	return c.RevokeLease(ctx, leaseID, userID, "revoked by its issuer")
}
