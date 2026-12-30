// issued_credentials.go — the offboarding view (FABLE-INFOSEC-AUTHZ-1 decision
// D-B (a), FABLE-INFOSEC-REDTEAM-1 decision D-4): the live dynamic-secret leases
// and machine tokens a principal issued, so the administrator who suspends,
// deletes or removes it from a project sees what it left behind and can revoke
// each item through the existing revoke routes (with their existing authority
// checks and audit rows). Nothing here revokes anything: an automatic revoke
// could break a running workload a person started (D-B (b), not decided).
//
// The view gathers; it does not widen. Each item is shown only if the caller
// could already list it through the existing per-item route: a lease needs
// secrets.read at the lease's project and environment (GET
// /dynamic-secrets/configs/{id}/leases), a machine token users.read at its
// machine identity's project (GET .../machine-identities/{id}/tokens). A
// permission lookup fault refuses the whole view (fail closed, never a short
// list that looks complete).
//
// A principal with more live items than maxIssuedCredentialRows is refused
// (ErrIssuedCredentialsOverCap), never shown the newest part: the storage fetch cuts
// the list before the permission filter, so a cut list could hide the very leases
// the offboarding reviewer needs to revoke.
//
// A lease or token issued before its issuer column existed (schema epoch 17 for
// leases, 18 for machine tokens) records no issuer and is never listed here.
package core

import (
	"context"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// maxIssuedCredentialRows is the row cap of the two storage fetches behind the view
// (maxUnboundedListRows in internal/storage/store, which fetch one row more so a cut
// list shows as more than this). TestListIssuedCredentials_RefusesOverTheStorageCap
// seeds more than the storage cap through real storage, so the two cannot drift apart.
const maxIssuedCredentialRows = 10000

// ErrIssuedCredentialsOverCap: the principal has more live leases or machine tokens
// than the view can list. Transports answer 422; the items are revoked through their
// own routes (per config, per machine identity) until the count is under the cap.
var ErrIssuedCredentialsOverCap = fmt.Errorf("issued credentials are over the cap of %d leases or machine tokens per principal; revoke some through their own routes and retry", maxIssuedCredentialRows)

// IssuerPrincipal names whose issued credentials to list: exactly one of the
// two ids is non-zero.
type IssuerPrincipal struct {
	UserID            uint
	MachineIdentityID uint
}

// IssuedLeaseView is one live lease in the offboarding view. No credential.
type IssuedLeaseView struct {
	LeaseID       string
	ConfigID      uint
	ProjectID     uint
	EnvironmentID uint
	RoleName      string
	Status        string // active | revoke_failed
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

// IssuedMachineTokenView is one live machine token in the offboarding view.
// No token hash.
type IssuedMachineTokenView struct {
	CredentialID      uint
	MachineIdentityID uint
	ProjectID         uint
	Name              string
	TokenPrefix       string
	CreatedAt         time.Time
	ExpiresAt         *time.Time
}

// IssuedCredentials is the offboarding view of one principal.
type IssuedCredentials struct {
	Leases        []IssuedLeaseView
	MachineTokens []IssuedMachineTokenView
}

// ListIssuedCredentials returns the live leases and machine tokens issuer
// issued that the caller (actorType, callerID) may see.
//
// For a user issuer, projectID != 0 narrows both lists to that project (the
// project-member removal view). The user need not exist any more: a deleted
// user's leases are exactly what the view is for.
//
// For a machine-identity issuer, projectID is the identity's project and is
// required: an identity outside it is ErrMachineIdentityNotFound (404, as on
// the other machine-identity routes). Only its leases are listed; the tokens a
// machine issues for peers are revoked with it already (F-042-1).
func (c *KeyorixCore) ListIssuedCredentials(ctx context.Context, actorType string, callerID uint, issuer IssuerPrincipal, projectID uint) (*IssuedCredentials, error) {
	if (issuer.UserID == 0) == (issuer.MachineIdentityID == 0) {
		return nil, validationErrorf("exactly one of user and machine identity must be named")
	}
	leaseProject := projectID
	if issuer.MachineIdentityID != 0 {
		if projectID == 0 {
			return nil, validationErrorf("project ID is required")
		}
		if _, err := c.machineInProject(ctx, projectID, issuer.MachineIdentityID); err != nil {
			return nil, err
		}
		leaseProject = 0
	}
	can := c.issuedViewAuthorizer(ctx, actorType, callerID)
	out := &IssuedCredentials{Leases: []IssuedLeaseView{}, MachineTokens: []IssuedMachineTokenView{}}

	leases, err := c.storage.ListLiveLeasesIssuedBy(ctx, issuer.UserID, issuer.MachineIdentityID, leaseProject)
	if err != nil {
		return nil, classifyReadErrorAs(err, nil, "")
	}
	if len(leases) > maxIssuedCredentialRows {
		return nil, ErrIssuedCredentialsOverCap // before the permission filter: see the file comment
	}
	for _, l := range leases {
		ok, err := can(permSecretsRead, Scope{ProjectID: l.ProjectID, EnvironmentID: l.EnvironmentID})
		if err != nil {
			return nil, err
		}
		if ok {
			out.Leases = append(out.Leases, issuedLeaseView(l))
		}
	}
	if issuer.UserID == 0 {
		return out, nil
	}

	creds, err := c.storage.ListLiveMachineCredentialsIssuedByUser(ctx, issuer.UserID, projectID, c.now())
	if err != nil {
		return nil, classifyReadErrorAs(err, nil, "")
	}
	if len(creds) > maxIssuedCredentialRows {
		return nil, ErrIssuedCredentialsOverCap
	}
	machineProject := map[uint]uint{}
	for _, cr := range creds {
		pid, seen := machineProject[cr.MachineIdentityID]
		if !seen {
			m, err := c.storage.GetMachineIdentity(ctx, cr.MachineIdentityID)
			if isPositiveNotFound(err) {
				// The identity is gone, so its tokens no longer authenticate.
				machineProject[cr.MachineIdentityID] = 0
				continue
			}
			if err != nil {
				return nil, classifyReadErrorAs(err, nil, "")
			}
			pid = m.ProjectID
			machineProject[cr.MachineIdentityID] = pid
		}
		if pid == 0 {
			continue
		}
		ok, err := can(permUsersRead, Scope{ProjectID: pid})
		if err != nil {
			return nil, err
		}
		if ok {
			out.MachineTokens = append(out.MachineTokens, IssuedMachineTokenView{
				CredentialID: cr.ID, MachineIdentityID: cr.MachineIdentityID, ProjectID: pid,
				Name: cr.Name, TokenPrefix: cr.TokenPrefix, CreatedAt: cr.CreatedAt, ExpiresAt: cr.ExpiresAt,
			})
		}
	}
	return out, nil
}

// issuedViewAuthorizer answers "may the caller exercise permission at scope",
// memoised per (permission, scope) for one view.
func (c *KeyorixCore) issuedViewAuthorizer(ctx context.Context, actorType string, callerID uint) func(string, Scope) (bool, error) {
	type key struct {
		perm  string
		scope Scope
	}
	seen := map[key]bool{}
	return func(perm string, scope Scope) (bool, error) {
		k := key{perm, scope}
		if v, ok := seen[k]; ok {
			return v, nil
		}
		ok, err := c.AuthorizePrincipal(ctx, actorType, callerID, perm, scope)
		if err != nil {
			return false, err
		}
		seen[k] = ok
		return ok, nil
	}
}

func issuedLeaseView(l *models.DynamicSecretLease) IssuedLeaseView {
	return IssuedLeaseView{
		LeaseID: l.LeaseID, ConfigID: l.ConfigID, ProjectID: l.ProjectID, EnvironmentID: l.EnvironmentID,
		RoleName: l.RoleName, Status: l.Status, IssuedAt: l.IssuedAt, ExpiresAt: l.ExpiresAt,
	}
}
