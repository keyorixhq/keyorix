// machine_identities.go — non-human project identities and their lifecycle (ADR-023).
//
// A machine identity (CI runner, k8s workload, service, automation) is a
// first-class project member kept separate from human users so the Members view
// can segment the two. Lifecycle is a 4-state machine:
//
//	pending → active → suspended ⇄ active        (revoked is terminal, reachable
//	                                              from any non-revoked state)
//
// `pending` is the credential-awaiting state for the machine-token issuance
// flow (ADR-030, see machine_token.go); identities created today start
// `active`. Every transition is audited. Machine-token issuance, hashing,
// revocation, and validation are fully implemented and wired into both the
// HTTP and gRPC auth middleware.
package core

import (
	"context"
	"fmt"
	"log"
	"runtime/debug"
	"slices"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/pkg/machinetypes"
)

// Machine identity types.
const (
	MachineTypeCI         = "ci"
	MachineTypeK8s        = "k8s"
	MachineTypeService    = "service"
	MachineTypeAutomation = "automation"
	MachineTypeOther      = "other"
	// MachineTypeAgent identifies an AI agent (ADR-061 Amendment 1): it reaches
	// Keyorix through keyorix-mcp and holds only the roles an admin grants it.
	// Set at creation only, like every identity type; it cannot hold an
	// administrative role (AssignMachineRole, requireAgentRoleNotAdministrative).
	MachineTypeAgent = "agent"
	// MachineTypeNode identifies a credential issued to a downstream Keyorix node
	// (storage.type: remote) — see #G79. RETAINED per ADR-085 even though the
	// RemoteStorage-sync proxy tree it originally gated is deleted and
	// server/middleware/node_credential.go's RequireNodeCredential has never
	// actually gated any real route (see that file's own doc) — `keyorix machine
	// create --type node` remains a valid command, and removing the type
	// forecloses a real node component being built properly later. It carries no
	// implicit RBAC permission of its own and must never be included in any role's
	// default/admin permission bundle.
	MachineTypeNode = "node"
)

// validMachineTypes is built from pkg/machinetypes, the list the CLI generates its --type
// help from, so the two cannot drift (#5822). TestValidMachineTypes_IncludesAgentAndNothingElseNew
// pins the constants above to it.
var validMachineTypes = func() map[string]struct{} {
	m := make(map[string]struct{}, len(machinetypes.All))
	for _, t := range machinetypes.All {
		m[t] = struct{}{}
	}
	return m
}()

// Machine identity states.
const (
	MachinePending   = "pending"
	MachineActive    = "active"
	MachineSuspended = "suspended"
	MachineRevoked   = "revoked"
)

// machineTransitions lists allowed next states. revoked is terminal.
var machineTransitions = map[string][]string{
	MachinePending:   {MachineActive, MachineRevoked},
	MachineActive:    {MachineSuspended, MachineRevoked},
	MachineSuspended: {MachineActive, MachineRevoked},
	MachineRevoked:   {},
}

func canTransitionMachine(from, to string) bool {
	return slices.Contains(machineTransitions[from], to)
}

// IsValidMachineTransition reports whether from->to is a legal machine-identity
// state transition (revoked is terminal). Exported so the raw-storage
// TransitionMachineIdentityStateProxy handler (server/http/handlers/machine_identities_proxy.go)
// can enforce the same legality check TransitionMachineIdentity's transaction body
// (transitionMachineInTx) applies, without duplicating machineTransitions — this is
// the one part of that check that is target-state-only (no actor/project context
// needed), unlike the cross-project guard, which is a caller-side concern that
// already ran on whichever server's core.TransitionMachineIdentity initiated the
// relayed call and cannot be meaningfully re-derived from the wire alone.
func IsValidMachineTransition(from, to string) bool {
	return canTransitionMachine(from, to)
}

// CreateMachineIdentity creates an active machine identity in a project.
func (c *KeyorixCore) CreateMachineIdentity(ctx context.Context, projectID uint, name, identityType, description, classification string, createdBy, createdByMachineID uint) (*models.MachineIdentity, error) {
	m, err := c.newMachineIdentityForCreate(projectID, name, identityType, description, classification, createdBy, createdByMachineID)
	if err != nil {
		return nil, err
	}
	// AUDIT-TX-2: the identity and its machine_identity.created row commit in
	// ONE transaction.
	var created *models.MachineIdentity
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		var err error
		if created, err = tx.CreateMachineIdentity(ctx, m); err != nil {
			return fmt.Errorf("failed to create machine identity: %w", err)
		}
		if err := requireLiveMachineProjectInTx(ctx, tx, projectID, "create a machine identity in it"); err != nil {
			return err
		}
		c.logMachineEventOn(ctx, tgt, "machine_identity.created", created, createdBy)
		return nil
	}); err != nil {
		return nil, err
	}
	return created, nil
}

// newMachineIdentityForCreate validates the inputs and builds the row
// CreateMachineIdentity would insert, WITHOUT writing anything. Extracted
// (#2867) so MigrateUserToMachine can run the validation before it takes any
// lock, and then do the insert on a tx handle it shares with the source user's
// suspension — the two must commit or roll back together.
//
// Deliberately takes no ctx and touches no storage: everything here is pure
// validation plus field assembly, which is what makes it safe to call before a
// transaction is open. The audit event (machine_identity.created) belongs to
// whoever does the insert, after commit, and is NOT emitted here.
func (c *KeyorixCore) newMachineIdentityForCreate(projectID uint, name, identityType, description, classification string, createdBy, createdByMachineID uint) (*models.MachineIdentity, error) {
	if projectID == 0 || name == "" {
		return nil, validationErrorf("project ID and name are required")
	}
	if identityType == "" {
		identityType = MachineTypeOther
	}
	if _, ok := validMachineTypes[identityType]; !ok {
		return nil, validationErrorf("invalid identity_type %q (want %s)", identityType, machinetypes.Pipe())
	}
	if !IsValidClassification(classification) {
		return nil, validationErrorf("classification must be one of public, internal, confidential, restricted (or empty)")
	}
	now := c.now()
	return &models.MachineIdentity{
		ProjectID:                  projectID,
		Name:                       name,
		IdentityType:               identityType,
		State:                      MachineActive,
		Description:                description,
		Classification:             classification,
		CreatedBy:                  createdBy,
		CreatedByMachineIdentityID: createdByMachineID,
		CreatedAt:                  now,
		UpdatedAt:                  now,
	}, nil
}

// ListMachineIdentities returns the machine identities in a project.
func (c *KeyorixCore) ListMachineIdentities(ctx context.Context, projectID uint) ([]*models.MachineIdentity, error) {
	return c.storage.ListMachineIdentities(ctx, projectID)
}

// ListStaleMachineIdentities returns a project's ACTIVE machine identities that have
// not authenticated within olderThan — abandoned credentials that are candidates for
// revocation (a security-hygiene aid). An identity that has never been seen counts
// from its creation time, so a freshly-created one isn't flagged until it has had the
// full window to be used. Suspended/revoked identities are excluded (already handled).
func (c *KeyorixCore) ListStaleMachineIdentities(ctx context.Context, projectID uint, olderThan time.Duration) ([]*models.MachineIdentity, error) {
	all, err := c.storage.ListMachineIdentities(ctx, projectID)
	if err != nil {
		return nil, err
	}
	cutoff := c.now().Add(-olderThan)
	var stale []*models.MachineIdentity
	for _, m := range all {
		if m.State != MachineActive {
			continue
		}
		last := m.CreatedAt
		if m.LastSeenAt != nil {
			last = *m.LastSeenAt
		}
		if last.Before(cutoff) {
			stale = append(stale, m)
		}
	}
	return stale, nil
}

// TransitionMachineIdentity advances a machine identity to a new state,
// enforcing the state machine, and audits the change. The machine must belong to
// projectID — the caller's authorization is scoped to that project, so a machine
// in another project must not be reachable through it (cross-project guard).
//
// #388: the read-check-write is done inside a transaction against a row obtained via
// LockMachineIdentityForUpdate, not a plain GetMachineIdentity — without a DB-level
// guard, two concurrent transitions racing off the same pre-transition state (e.g.
// one to revoked, one racing back to active from suspended) can each independently
// pass canTransitionMachine, and whichever write landed last would silently win
// outright, un-revoking a just-revoked machine identity. The row lock (Postgres:
// SELECT ... FOR UPDATE) serializes this across replicas; the transaction alone
// serializes it on SQLite (always single-process).
//
// Finding #518: the actual write goes through TransitionMachineIdentityState, a
// conditional "WHERE id = ? AND state = ?" persist, rather than a plain
// UpdateMachineIdentity — because storage.type: remote's RemoteStorage.WithTransaction
// was a no-op passthrough over HTTP (no real transaction/row-lock spanned the Lock
// call and the write), so a plain Lock-then-Update proxy pair would have silently
// lost the #388 guarantee entirely under remote mode. Gating the write itself on
// the state this call observed under the lock restored the guarantee across that
// HTTP hop: a lost race reports matched=false, treated identically to an illegal
// transition. This makes no behavioral difference against LocalStorage (the lock
// already guarantees the state can't have moved by the time the conditional write
// runs).
// transitionMachineInTx performs the state transition inside an existing transaction.
// It is the body of TransitionMachineIdentity's WithTransaction closure, extracted to
// keep the outer function's cognitive complexity within limits.
func (c *KeyorixCore) transitionMachineInTx(ctx context.Context, tx storage.Storage, projectID, id uint, to string, now time.Time) (*models.MachineIdentity, error) {
	m, err := tx.LockMachineIdentityForUpdate(ctx, id)
	if err != nil {
		// A fault on the lock read is ErrStorageReadUnavailable, not "not found":
		// the revoke/suspend was never applied and must be retried.
		return nil, classifyReadErrorAs(err, ErrMachineIdentityNotFound, "machine identity not found")
	}
	if m.ProjectID != projectID {
		// Cross-project guard: report as "not found" (not a permission error) to
		// avoid confirming the machine's existence to a caller scoped elsewhere.
		return nil, notFoundAs(ErrMachineIdentityNotFound, "machine identity not found")
	}
	fromState := m.State
	if !canTransitionMachine(fromState, to) {
		return nil, refuseAs(ErrMachineTransitionInvalid, fmt.Errorf("cannot transition machine identity from %s to %s", fromState, to))
	}
	m.State = to
	m.UpdatedAt = now
	// #3433: any explicit transition makes the identity's state an admin decision, so
	// a later RestoreProject must not re-activate it as the cascade's own suspension.
	m.CascadeSuspendedProjectID = 0
	m.CascadeSuspendedAt = nil
	if to == MachineRevoked {
		m.RevokedAt = &now
	}
	matched, err := tx.TransitionMachineIdentityState(ctx, m, fromState)
	if err != nil {
		return nil, fmt.Errorf("failed to update machine identity: %w", err)
	}
	if !matched {
		// Lost the race: the row's persisted state moved away from fromState
		// between the lock read and this write (#388) — treat exactly like an
		// illegal transition rather than silently overwriting the winner.
		return nil, refuseAs(ErrMachineTransitionInvalid, fmt.Errorf("cannot transition machine identity from %s to %s", fromState, to))
	}
	if to == MachineActive {
		// After the write (LockLiveProject's ordering contract): an identity of a
		// deleted project is not re-activated; RestoreProject brings back the ones
		// its delete suspended.
		if err := requireLiveMachineProjectInTx(ctx, tx, m.ProjectID, "re-activate its machine identities"); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// requireLiveMachineProjectInTx refuses a write that makes a machine identity of
// projectID usable (create, re-activate, mint a token) when the project is
// soft-deleted. It must run in the write's transaction, AFTER the write: on
// Postgres LockLiveProject holds FOR SHARE on the project row, so a concurrent
// DeleteProject cascade (FOR UPDATE on that row, then
// SuspendMachineIdentitiesForDeletedProject) either commits first and is seen
// here, or waits and then suspends what this write committed
// (INV-STORE-project-delete-suspends-machine-identities).
func requireLiveMachineProjectInTx(ctx context.Context, tx storage.Storage, projectID uint, action string) error {
	live, err := tx.LockLiveProject(ctx, projectID)
	if err != nil {
		return err
	}
	if !live {
		return storage.NotFound(storage.ErrProjectNotFound,
			fmt.Sprintf("%s: project %d was deleted; restore it before you %s",
				i18n.T("ErrorNotFound", nil), projectID, action), nil)
	}
	return nil
}

func (c *KeyorixCore) TransitionMachineIdentity(ctx context.Context, projectID, id uint, to string, actorID uint) (*models.MachineIdentity, error) {
	now := c.now()
	var result *models.MachineIdentity
	var issuedHashes []string
	// AUDIT-TX-3: suspend and revoke are revocations, so never blocked by the audit
	// log, their row owed from this transaction; re-activating restores a credential
	// holder's access, so that one is grant-shaped and fails closed.
	settle, err := c.auditedByDirection(ctx, to == MachineActive, func(tx storage.Storage, tgt auditTarget) error {
		var err error
		if result, err = c.transitionMachineInTx(ctx, tx, projectID, id, to, now); err != nil {
			return err
		}
		c.logMachineEventOn(ctx, tgt, "machine_identity."+machineVerb(to), result, actorID)
		switch to {
		case MachineSuspended:
			issuedHashes, err = c.revokeTokensIssuedByMachineOn(ctx, tx, tgt, actorID, id, "suspending")
		case MachineRevoked:
			issuedHashes, err = c.revokeTokensIssuedByMachineOn(ctx, tx, tgt, actorID, id, "revoking")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	// The peer tokens the suspended or revoked identity's credentials issued are
	// evicted with the identity's own, before the owed row is appended.
	c.clearCachedTokens(issuedHashes...)
	// Suspend or revoke must evict every credential from the auth cache
	// immediately so the identity stops authenticating on the next HTTP request
	// rather than after validTokenTTL (30s). The HTTP handler also calls
	// InvalidateTokenCacheByHash directly (defence-in-depth); this call moves
	// the eviction into the core so gRPC callers (which have no HTTP middleware
	// reference) get the same guarantee automatically (#r124).
	if to == MachineSuspended || to == MachineRevoked {
		c.evictMachineIdentityCacheOrFlush(ctx, id, to)
	}
	if to == MachineActive {
		c.clearMachineIdentityCachedTokens(ctx, id)
	}
	settle() // after the eviction: the audit log never delays a revocation taking effect
	return result, nil
}

// revokeTokensIssuedByMachineOn revokes, on tx, every token a credential of
// machine identity id issued for a peer, transitively (F-042-1, REVIEW-5444
// MEDIUM-2), when the identity is suspended or revoked (verb, "suspending" or
// "revoking", names the cause in the audit row; DeleteProject's cascade passes one
// naming the project soft-delete). Suspending or revoking the identity is
// the usual response to a compromised machine; without this its credentials
// stop working but the peer tokens they issued stay live
// (AUTHN-LINEAGE-TAILS-1). The revocation of the peer tokens is not undone by
// re-activating the identity: they are revoked, not suspended, like the
// children of a revoked credential. It runs after transitionMachineInTx has
// row-locked and updated the identity, so an issue racing it either commits
// first and is swept here, or sees the identity no longer active
// (requireLiveMachineIssuerInTx).
func (c *KeyorixCore) revokeTokensIssuedByMachineOn(ctx context.Context, tx storage.Storage, tgt auditTarget, actorID, id uint, verb string) ([]string, error) {
	creds, err := tx.ListMachineIdentityCredentials(ctx, id)
	if err != nil {
		return nil, err
	}
	var hashes []string
	for _, cr := range creds {
		h, err := c.revokeIssuedMachineTokensOn(ctx, tx, tgt, actorID, cr.ID,
			fmt.Sprintf("%s machine identity %d (its credential %d)", verb, id, cr.ID))
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, h...)
	}
	return hashes, nil
}

// evictMachineIdentityCacheOrFlush evicts machine identity id's credentials from the HTTP
// auth cache after its state transition to `to` has ALREADY committed (called only from
// TransitionMachineIdentity, after its WithTransaction has returned successfully) — this
// is best-effort cache immediacy, not the durable control; the transition itself already
// succeeded regardless of what happens in here.
//
// Found live by FuzzStorageFaultOperations (kind=panic on ListMachineIdentityCredentials's
// first call, input ff58003231): the previous version of this logic had no recover(), so a
// panic here — not just an error return — unwound past the already-committed transition,
// through the HTTP handler, and was caught by the outer Recovery middleware as a generic
// 500, misreporting a successful revoke/suspend as a failure (oracle (a) violation). The
// panic itself is fault-injection-only (internal/faultstorage's KindPanic, a deliberate
// resilience probe -- the fuzz harness's own way of asking "what if a storage call panics
// instead of erroring", not evidence of a real nil-pointer bug in ListMachineIdentityCredentials
// itself), but the missing recover() was real: any future genuine panic in the storage layer
// (a nil driver, a corrupted-row type assertion, anything) would have hit the exact same gap.
// This is the same failure shape evictUserSessionCache (account.go) was fixed for after
// docs/findings/2026-09-23-FINDING-breakglass-revoke-half-commit.md -- that fix recovers and
// logs but otherwise gives up on eviction; this one goes further (see below) because a missed
// machine-token eviction is reachable over gRPC too, which has no independent fallback evictor.
//
// Fail-closed on top of best-effort: when the exact credential hashes can't be determined
// (the lookup errored after one retry, or panicked), evicting nothing would leave EVERY
// credential of this identity live in cache for up to validTokenTTL after a revoke/suspend
// that already took effect in storage. Instead, flush every machine-token cache entry
// system-wide (c.machineTokenCacheFlusher) -- broader than this one identity, but bounded to
// machine principals only (human sessions/PATs are untouched), and self-healing: every
// machine principal simply re-validates against the DB (which will correctly see this
// identity's new state) on its next request.
func (c *KeyorixCore) evictMachineIdentityCacheOrFlush(ctx context.Context, id uint, to string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: machine identity %d: eviction after transition to %q panicked (state transition already committed, unaffected): %v — flushing all machine-token cache entries\n%s", id, to, panicText(r), debug.Stack())
			if c.machineTokenCacheFlusher != nil {
				c.machineTokenCacheFlusher()
			}
		}
	}()
	hashes, herr := c.MachineTokenHashes(ctx, id)
	if herr != nil {
		// CMI-3: one immediate retry before giving up — a missed eviction here
		// is not just defence-in-depth for gRPC-originated transitions (unlike
		// the HTTP handler, server/grpc/services/machine_identity_service.go's
		// TransitionMachineIdentity has no independent fallback eviction), so
		// it's worth absorbing a single transient storage blip.
		hashes, herr = c.MachineTokenHashes(ctx, id)
	}
	if herr != nil {
		// Give up on a precise eviction rather than block the already-committed state
		// transition on further storage retries, but fail CLOSED: flush every
		// machine-token cache entry so nothing of this identity's can be served from a
		// stale positive cache hit, visible to operators via the SECURITY log rather
		// than silently swallowed.
		log.Printf("SECURITY: machine identity %d: failed to evict credentials from the auth cache after transition to %q: %v — flushing all machine-token cache entries", id, to, herr)
		if c.machineTokenCacheFlusher != nil {
			c.machineTokenCacheFlusher()
		}
		return
	}
	c.invalidateTokenCache(hashes...)
}

// clearMachineIdentityCachedTokens deletes the auth-cache entries of machine
// identity id's credentials after its re-activation has committed. A use of a
// token while the identity was suspended is negative-cached for
// invalidTokenTTL; without this the re-activated identity kept being refused
// until that entry expired. It only deletes entries that exist
// (clearCachedTokens), never writes a tombstone: the same choice and reasoning
// as setAccountState's needsCacheClearSweep for a user becoming active (#2402).
// Best effort: a stale negative entry can only refuse, never grant, so a lookup
// failure or panic is logged and the committed transition stands.
func (c *KeyorixCore) clearMachineIdentityCachedTokens(ctx context.Context, id uint) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("machine identity %d: clearing cached tokens after re-activation panicked (transition already committed): %v", id, panicText(r))
		}
	}()
	hashes, err := c.MachineTokenHashes(ctx, id)
	if err != nil {
		log.Printf("machine identity %d: could not clear cached tokens after re-activation (transition already committed; a cached refusal lasts until it expires): %v", id, err)
		return
	}
	c.clearCachedTokens(hashes...)
}

// ClassifyMachineIdentity sets (or clears, with "") the data-classification label
// on a machine identity, project-scoped (cross-project guard), and audits the change.
func (c *KeyorixCore) ClassifyMachineIdentity(ctx context.Context, projectID, id uint, level string, actorID uint) (*models.MachineIdentity, error) {
	if !IsValidClassification(level) {
		return nil, validationErrorf("classification must be one of public, internal, confidential, restricted (or empty to clear)")
	}
	m, err := c.machineInProject(ctx, projectID, id)
	if err != nil {
		return nil, err
	}
	if m.Classification == level {
		return m, nil // no-op
	}
	old := m.Classification
	fromState := m.State
	m.Classification = level
	m.UpdatedAt = c.now()
	// #G42: a blind c.storage.UpdateMachineIdentity (full-row Save) here would
	// race TransitionMachineIdentity — m was read above via machineInProject,
	// so a concurrent suspend/revoke landing between that read and this write
	// would be silently reverted (or, if this write lands first, silently
	// clobbered), resurrecting a just-revoked identity. Route through the
	// same conditional write TransitionMachineIdentity itself uses, gated on
	// the state this call actually observed.
	//
	// AUDIT-TX-3: the new label and its audit row commit together (fail closed).
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		matched, terr := tx.TransitionMachineIdentityState(ctx, m, fromState)
		if terr != nil {
			return fmt.Errorf("failed to update machine identity: %w", terr)
		}
		if !matched {
			return fmt.Errorf("machine identity %d: %w", m.ID, ErrMachineStateConflict)
		}
		aid, pid := actorID, m.ProjectID
		diff := fmt.Sprintf(`{"classification":{"before":%q,"after":%q}}`, old, level)
		c.writeAuditEventDiffOn(ctx, tgt, "machine_identity.classified", &aid, nil, &pid, "",
			fmt.Sprintf("machine identity %d (%s) classification set to %q", m.ID, m.Name, level), diff)
		return nil
	}); err != nil {
		return nil, err
	}
	return m, nil
}

func machineVerb(to string) string {
	switch to {
	case MachineActive:
		return "activated"
	case MachineSuspended:
		return "suspended"
	case MachineRevoked:
		return "revoked"
	default:
		return to
	}
}

// logMachineEventOn writes a machine identity event through an explicit audit
// target (audit_target.go) — the access-review revoke path writes a machine role
// removal's event inside the same transaction as the removal.
func (c *KeyorixCore) logMachineEventOn(ctx context.Context, tgt auditTarget, eventType string, m *models.MachineIdentity, actorID uint) {
	aid, pid := actorID, m.ProjectID
	c.writeAuditEventFullOn(ctx, tgt, eventType, &aid, nil, &pid, "",
		machineEventDescription(eventType, m))
}

// logMachineTokenEventOn is logMachineEventOn for a token_issued or token_rotated
// row: the description also names the lifetime the token was stored with.
func (c *KeyorixCore) logMachineTokenEventOn(ctx context.Context, tgt auditTarget, eventType string, m *models.MachineIdentity, actorID uint, expiresAt *time.Time) {
	aid, pid := actorID, m.ProjectID
	c.writeAuditEventFullOn(ctx, tgt, eventType, &aid, nil, &pid, "",
		machineEventDescription(eventType, m)+"; token "+machineTokenLifetimeNote(expiresAt))
}

// machineEventDescription words the audit description for what happened
// (the event), then appends the identity's name, type, project and current
// state so no field of the earlier "machine identity … → state" text is lost.
func machineEventDescription(eventType string, m *models.MachineIdentity) string {
	what := "machine identity event " + eventType
	switch eventType {
	case "machine_identity.created":
		what = "created machine identity"
	case "machine_identity.token_issued":
		what = "issued token for machine identity"
	case "machine_identity.token_rotated":
		what = "rotated token for machine identity"
	case "machine_identity.token_revoked":
		what = "revoked token of machine identity"
	case "machine_identity.role_granted":
		what = "granted role to machine identity"
	case "machine_identity.role_removed":
		what = "removed role from machine identity"
	case "machine_identity.oidc_bound":
		what = "bound OIDC trust to machine identity"
	case "machine_identity.oidc_unbound":
		what = "unbound OIDC trust from machine identity"
	case "machine_identity.activated":
		what = "activated machine identity"
	case "machine_identity.suspended":
		what = "suspended machine identity"
	case "machine_identity.revoked":
		what = "revoked machine identity"
	case EventMachineTokenLifetimeCapped:
		what = "lowered a stored token's expiry to the agent ceiling for machine identity"
	}
	return fmt.Sprintf("%s %q (%s) in project %d (state: %s)", what, m.Name, m.IdentityType, m.ProjectID, m.State)
}
