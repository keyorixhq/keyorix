// pat.go — Personal Access Tokens (ADR-027, ADR-042).
//
// A PAT is a long-lived bearer credential a user creates from the My Account page.
// It authenticates API requests AS that user. By default it inherits the owner's
// full permission set; optionally (ADR-042) it carries a least-privilege
// restriction — a permission allowlist and/or a single-project or single-
// environment scope — that narrows it below the owner (never above). The raw
// token is returned once on
// creation; only its SHA-256 hash is stored. Raw tokens carry the patPrefix so the
// auth middleware can route them to ValidatePATToken and secret scanners can detect
// leaks.
package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	// patPrefix marks a raw PAT. Load-bearing: middleware routing + secret scanning.
	patPrefix = "kx_pat_"
)

// EventPATCreated/EventPATRevoked are audited on every self-service PAT
// create/revoke (F3, audit-completeness campaign). Descriptions carry only
// the token id/name, never the raw token or its hash.
const (
	EventPATCreated = "pat.created"
	EventPATRevoked = "pat.revoked"
)

// ErrPATExpiresInPast refuses a PAT whose expires_at is not after now: it would be
// issued already expired and shown once, a credential that can never be used. It
// wraps ErrInvalidInput so every transport answers it as a validation error (400).
var ErrPATExpiresInPast = fmt.Errorf("%w: expires_at must be in the future", ErrInvalidInput)

// CreatePATResult carries the freshly created token plus its one-time plaintext.
// The plaintext is never persisted and never returned again.
type CreatePATResult struct {
	Token      *models.PersonalAccessToken
	PlainToken string
}

// CreateOwnPAT generates a new personal access token for the caller. expiresAt may
// be nil for a non-expiring token; otherwise it must be after now
// (ErrPATExpiresInPast). scopes, when non-empty, is a least-privilege
// permission allowlist (ADR-042); projectScope/environmentScope, when non-zero,
// confine the token to a single project / environment. All only ever NARROW the
// token below its owner — they are enforced at request time as a filter
// intersected with the owner's live permissions, so a token can never grant more
// than its owner currently holds.
func (c *KeyorixCore) CreateOwnPAT(ctx context.Context, userID uint, name string, expiresAt *time.Time, scopes []string, projectScope, environmentScope uint, allowedCIDRs []string) (*CreatePATResult, error) { // NOSONAR -- domain-driven parameter count
	if userID == 0 {
		return nil, validationError(fmt.Errorf("%s: %s", i18n.T("ErrorValidation", nil), "user ID is required"))
	}
	// PAT-GUARD-1: a restricted PAT must not mint a token. The child is
	// unrestricted unless asked otherwise, so this was a one-call escape from every
	// dimension of the restriction (project, environment, permissions and the CIDR
	// allowlist). Creation never runs Authorize, so the chokepoint could not catch it.
	if patRestrictionFromContext(ctx) != nil {
		return nil, ErrRestrictedPATCannotMintPAT
	}
	if strings.TrimSpace(name) == "" {
		return nil, validationError(fmt.Errorf("%s: token name is required", i18n.T("ErrorValidation", nil)))
	}
	// The stored name is the trimmed one, so that is what is checked. A token cannot be
	// renamed, so no stored row needs the unchanged-name allowance the updates have.
	if err := checkNameText("token name", "name", strings.TrimSpace(name)); err != nil {
		return nil, validationError(err)
	}
	// nil = never expires; an expiry at or before now is refused here, in core, so
	// every caller is covered, not only the HTTP handler.
	if expiresAt != nil && !expiresAt.After(c.now()) {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorValidation", nil), ErrPATExpiresInPast)
	}
	// F-042-1: a PAT minted by a request that a PAT authenticated is that PAT's
	// child: it never outlives the parent (its expiry is capped at the parent's)
	// and RevokeOwnPAT revokes it with the parent.
	parentID, expiresAt, err := c.patParentFor(ctx, userID, expiresAt)
	if err != nil {
		return nil, err
	}

	scopesJSON, err := encodePATScopes(scopes)
	if err != nil {
		return nil, validationError(fmt.Errorf("%s: %w", i18n.T("ErrorValidation", nil), err))
	}

	cidrsJSON, err := encodePATCIDRs(allowedCIDRs)
	if err != nil {
		return nil, validationError(fmt.Errorf("%s: %w", i18n.T("ErrorValidation", nil), err))
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	raw := patPrefix + base64.RawURLEncoding.EncodeToString(b)

	pat := &models.PersonalAccessToken{
		UserID:           userID,
		Name:             strings.TrimSpace(name),
		TokenHash:        sha256Hex(raw),
		TokenPrefix:      raw[:len(patPrefix)+6], // e.g. "kx_pat_ab12cd" for display
		Scopes:           scopesJSON,
		ProjectScope:     projectScope,
		EnvironmentScope: environmentScope,
		AllowedCIDRs:     cidrsJSON,
		ExpiresAt:        expiresAt,
		CreatedAt:        c.now().UTC(),
		ParentPATID:      parentID,
	}
	// AUDIT-TX-2: the token and its pat.created row commit in ONE transaction,
	// so a credential is never minted unaudited.
	var created *models.PersonalAccessToken
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		var err error
		if created, err = tx.CreatePersonalAccessToken(ctx, pat); err != nil {
			return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
		}
		if err := c.requireLivePATParentInTx(ctx, tx, created); err != nil {
			return err
		}
		// Description never carries the raw token or its hash — only the id/name,
		// same discipline as every other credential-creation audit event.
		c.writeAuditEventFullOn(ctx, tgt, EventPATCreated, actorPtr(userID), nil, nil, "",
			fmt.Sprintf("user %d created PAT %d (%q)", userID, created.ID, created.Name))
		return nil
	}); err != nil {
		return nil, err
	}
	return &CreatePATResult{Token: created, PlainToken: raw}, nil
}

// ListOwnPATs returns the caller's tokens (hashes are never exposed by the HTTP DTO).
func (c *KeyorixCore) ListOwnPATs(ctx context.Context, userID uint) ([]*models.PersonalAccessToken, error) {
	if userID == 0 {
		return nil, validationError(fmt.Errorf("%s: %s", i18n.T("ErrorValidation", nil), "user ID is required"))
	}
	return c.storage.ListPersonalAccessTokensByUser(ctx, userID)
}

// ErrPATNotFound is matched (errors.Is) by RevokeOwnPAT's refusal when the token does not
// exist or belongs to another user (one answer, so ids cannot be enumerated). Any other
// failure is a storage fault (ErrStorageReadUnavailable) or a failed write, never this.
var ErrPATNotFound = errors.New("personal access token not found")

// RevokeOwnPAT revokes one of the caller's tokens after verifying ownership. A token
// owned by another user is reported as not found to prevent ID enumeration. On success
// it returns the token's hash so the caller can evict the auth cache immediately: the
// HTTP token cache is keyed by SHA-256(raw token), which equals the stored TokenHash,
// so without eviction a revoked PAT would keep authenticating until the cache TTL.
func (c *KeyorixCore) RevokeOwnPAT(ctx context.Context, userID, tokenID uint) (tokenHash string, err error) {
	notFound := refuseAs(ErrPATNotFound, fmt.Errorf("%s: token not found", i18n.T("ErrorNotFound", nil)))
	if userID == 0 || tokenID == 0 {
		// No token has id 0, and a principal with no user id (a machine identity) owns none:
		// the one uniform not-found, as the handler answered before the sentinel existed.
		return "", notFound
	}
	pat, err := c.storage.GetPersonalAccessTokenByID(ctx, tokenID)
	if err != nil {
		if isPositiveNotFound(err) {
			return "", notFound
		}
		// A read FAULT is a retry answer, not proof the token is gone.
		return "", &storageReadFault{cause: err}
	}
	if pat.UserID != userID {
		return "", notFound
	}
	// AUDIT-TX-3: a revocation: never blocked or delayed by the audit log. Its row is
	// owed from this transaction, and appended only after the token is evicted from
	// the auth cache (the caller evicts too; this is idempotent).
	var childHashes []string
	settle, err := c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := tx.RevokePersonalAccessToken(ctx, tokenID); err != nil {
			return err
		}
		c.writeAuditEventFullOn(ctx, tgt, EventPATRevoked, actorPtr(userID), nil, nil, "",
			fmt.Sprintf("user %d revoked PAT %d (%q)", userID, pat.ID, pat.Name))
		var cerr error
		childHashes, cerr = c.revokePATDescendantsOn(ctx, tx, tgt, userID, tokenID)
		return cerr
	})
	if err != nil {
		if errors.Is(err, storage.ErrPersonalAccessTokenNotFound) {
			// Deleted between the read and the revoke (CORE-FAULT-TAILS-1): the token is
			// gone, so the answer is the uniform not-found, not a failed write. Still
			// evict it: a cached entry must not outlive the row.
			c.invalidateTokenCache(pat.TokenHash)
			return "", notFound
		}
		return "", err
	}
	c.invalidateTokenCache(append([]string{pat.TokenHash}, childHashes...)...)
	settle()
	return pat.TokenHash, nil
}

// ErrPATParentNotLive refuses a PAT mint whose authenticating (parent) PAT was
// revoked or expired between authentication and the mint (F-042-1).
var ErrPATParentNotLive = errors.New("the personal access token authenticating this request is no longer valid")

// patParentFor resolves the PAT that authenticated ctx (WithCallingPAT) as the
// parent of a PAT userID is minting: it returns the parent's id and the child's
// expiry capped at the parent's. A session-authenticated request has no parent
// and keeps expiresAt. Fails closed: a parent that is gone, revoked, expired or
// owned by someone else refuses the mint.
func (c *KeyorixCore) patParentFor(ctx context.Context, userID uint, expiresAt *time.Time) (*uint, *time.Time, error) {
	pid := callingPATFromContext(ctx)
	if pid == 0 {
		return nil, expiresAt, nil
	}
	parent, err := c.storage.GetPersonalAccessTokenByID(ctx, pid)
	if err != nil {
		if isPositiveNotFound(err) {
			return nil, nil, validationError(ErrPATParentNotLive)
		}
		return nil, nil, &storageReadFault{cause: err}
	}
	if parent.UserID != userID || parent.Revoked || (parent.ExpiresAt != nil && !parent.ExpiresAt.After(c.now())) {
		return nil, nil, validationError(ErrPATParentNotLive)
	}
	if parent.ExpiresAt != nil && (expiresAt == nil || expiresAt.After(*parent.ExpiresAt)) {
		capped := parent.ExpiresAt.UTC()
		expiresAt = &capped
	}
	return &parent.ID, expiresAt, nil
}

// requireLivePATParentInTx re-reads child's parent on tx, after the child
// insert, and refuses the mint if the parent is no longer live (F-042-1,
// REVIEW-5444 MEDIUM-1). patParentFor's read runs before the transaction: a
// RevokeOwnPAT that commits between that read and this insert sweeps the
// parent's children without seeing this one, which would leave a live child of
// a revoked parent. The read takes FOR SHARE on Postgres
// (LockPersonalAccessTokenForShare), so a concurrent revocation either commits
// first and is seen here, or waits for this commit and its sweep sees the child.
func (c *KeyorixCore) requireLivePATParentInTx(ctx context.Context, tx storage.Storage, child *models.PersonalAccessToken) error {
	if child.ParentPATID == nil {
		return nil
	}
	parent, err := tx.LockPersonalAccessTokenForShare(ctx, *child.ParentPATID)
	if err != nil {
		if isPositiveNotFound(err) {
			return validationError(ErrPATParentNotLive)
		}
		return &storageReadFault{cause: err}
	}
	if parent.UserID != child.UserID || parent.Revoked || (parent.ExpiresAt != nil && !parent.ExpiresAt.After(c.now())) {
		return validationError(ErrPATParentNotLive)
	}
	// The cap was computed from the pre-transaction read; a parent whose expiry
	// moved earlier since then refuses rather than minting a child that outlives it.
	if parent.ExpiresAt != nil && (child.ExpiresAt == nil || child.ExpiresAt.After(*parent.ExpiresAt)) {
		return validationError(ErrPATParentNotLive)
	}
	return nil
}

// revokePATDescendantsOn revokes, on tx, every unrevoked PAT of userID that
// descends from rootID through ParentPATID (F-042-1), writes one pat.revoked row
// naming them, and returns their hashes for cache eviction. A child always has
// its parent's owner, so the owner's token list holds the whole tree.
func (c *KeyorixCore) revokePATDescendantsOn(ctx context.Context, tx storage.Storage, tgt auditTarget, userID, rootID uint) ([]string, error) {
	all, err := tx.ListPersonalAccessTokensByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	children := make(map[uint][]*models.PersonalAccessToken)
	for _, p := range all {
		if p.ParentPATID != nil {
			children[*p.ParentPATID] = append(children[*p.ParentPATID], p)
		}
	}
	var hashes []string
	var ids []uint
	seen := map[uint]bool{rootID: true}
	for queue := []uint{rootID}; len(queue) > 0; queue = queue[1:] {
		for _, ch := range children[queue[0]] {
			if seen[ch.ID] {
				continue
			}
			seen[ch.ID] = true
			queue = append(queue, ch.ID)
			if ch.Revoked {
				continue
			}
			if err := tx.RevokePersonalAccessToken(ctx, ch.ID); err != nil && !errors.Is(err, storage.ErrPersonalAccessTokenNotFound) {
				return nil, err
			}
			hashes = append(hashes, ch.TokenHash)
			ids = append(ids, ch.ID)
		}
	}
	if len(ids) > 0 {
		c.writeAuditEventFullOn(ctx, tgt, EventPATRevoked, actorPtr(userID), nil, nil, "",
			fmt.Sprintf("user %d revoked PAT %d; the PATs it minted were revoked with it: %v", userID, rootID, ids))
	}
	return hashes, nil
}

// ValidatePATToken resolves a raw PAT to its owning user, role names, any
// least-privilege restriction (ADR-042; nil when the token is unrestricted),
// and the PAT's row id, mirroring the shape of ValidateSessionToken so the
// auth middleware can use either. It rejects revoked/expired tokens and
// inactive users. The caller (middleware) is expected to gate on the
// patPrefix.
//
// #G60: this deliberately does NOT touch last_used_at itself. A PAT's network
// allowlist (the restriction's AllowedCIDRs) is evaluated by the CALLER
// (server/middleware, server/grpc/interceptors), strictly after this function
// returns — stamping last_used_at in here would record the token as "used"
// even for a request the caller is about to reject outright for arriving
// from a disallowed network, making the timestamp lie about whether the
// token actually succeeded from that request's source. The returned PAT id
// lets the caller invoke TouchPATLastUsed itself, once its own restriction
// check has actually passed.
//
// A storage failure while reading the owner's roles returns
// ErrRoleResolutionUnavailable (#1944) — never an empty role list.
func (c *KeyorixCore) ValidatePATToken(ctx context.Context, raw string) (*models.User, []string, *PATRestriction, uint, error) {
	if !strings.HasPrefix(raw, patPrefix) {
		return nil, nil, nil, 0, fmt.Errorf("not a personal access token")
	}
	pat, err := c.storage.GetPersonalAccessTokenByHash(ctx, sha256Hex(raw))
	if err != nil {
		return nil, nil, nil, 0, credentialLookupError(err, "invalid token")
	}
	if pat.Revoked {
		return nil, nil, nil, 0, ErrPATRevoked
	}
	if IsPATExpired(pat, c.authEffectiveNow()) {
		c.emitPATExpiredNotification(ctx, pat)
		return nil, nil, nil, 0, ErrPATExpired
	}
	user, err := c.storage.GetUser(ctx, pat.UserID)
	if err != nil {
		return nil, nil, nil, 0, credentialLookupError(err, "user not found")
	}
	if !user.IsActive {
		return nil, nil, nil, 0, fmt.Errorf("user inactive")
	}
	// A suspended/blocked account must not authenticate via a PAT either. SuspendUser sets
	// account_state but deliberately leaves is_active untouched (and kills sessions), so
	// without this an admin's suspend would cut off session access yet leave the user's
	// personal access tokens fully working. Mirror ValidateSessionToken's account-state
	// gate so suspension is immediately effective on every credential type.
	if AccountLoginBlocked(user.ID, user.AccountState) {
		return nil, nil, nil, 0, fmt.Errorf("account is not active")
	}

	restriction := patRestrictionFrom(pat)

	roles, err := c.storage.GetUserRoles(ctx, user.ID)
	if err != nil {
		// #1944: fail the validation with a distinguishable, retryable error
		// instead of returning a valid-looking identity with an empty role
		// list (see ErrRoleResolutionUnavailable).
		return nil, nil, nil, 0, ErrRoleResolutionUnavailable
	}
	roleNames := make([]string, len(roles))
	for i, r := range roles {
		roleNames[i] = r.Name
	}
	return user, roleNames, restriction, pat.ID, nil
}

// TouchPATLastUsed records that PAT patID was just used. Split out of
// ValidatePATToken (#G60) so the caller only stamps last_used_at AFTER its
// own network-restriction (CIDR allowlist) check has passed — see
// ValidatePATToken's doc comment for why touching unconditionally during
// validation was misleading. The use is recorded in memory and written by
// the last-used coalescer within lastUsedFlushInterval (OPT-LASTUSED-1), so
// the request runs no statement and never waits on the token's row lock.
func (c *KeyorixCore) TouchPATLastUsed(_ context.Context, patID uint) {
	if patID == 0 {
		return
	}
	c.lastUsed().record(lastUsedKey{lastUsedPAT, patID}, c.now())
}

// CurrentPATRestriction re-fetches a PAT's restriction fresh from storage by its
// raw token, bypassing any cached UserContext snapshot the auth middleware may be
// holding (#146). The middleware's short-circuit cache holds a validated token's
// full UserContext — including PATRestriction.AllowedCIDRs — for up to
// validTokenTTL; on a cache HIT the network-allowlist check would otherwise be
// enforced against that stale snapshot, not the token's current restriction. This
// lets the network check re-verify fresh on every request regardless of cache
// state, at the cost of one extra lightweight lookup per PAT-authenticated
// request (session/machine tokens carry no such per-request-narrowable
// restriction and are unaffected). Returns an error on any lookup failure — the
// caller must NOT treat that as "unrestricted" (that would fail OPEN on the exact
// check this exists to keep honest). Since CACHE-FAILCLOSED-1 the caller does
// not fall back to the last-known restriction either: a failed re-check
// refuses the request as temporarily unavailable (INV-MW-cache-hit-recheck-
// fails-closed), because the same failed read is the one that would have seen
// a revocation.
//
// #G18: also surfaces ErrPATRevoked/ErrPATExpired — previously this only ever
// read Permissions/ProjectID/EnvironmentID/AllowedCIDRs off the freshly-read
// row and silently discarded Revoked/ExpiresAt, so a cache-hit request kept
// authenticating with a PAT that had been revoked or had expired since the
// cache entry was written, for up to validTokenTTL. The caller must now treat
// these two sentinels as "deny the request", not as a transient lookup
// failure to degrade past (see serveAuthCacheHit).
//
// It also re-checks the OWNING ACCOUNT, as ValidatePATToken's slow path does
// (IsActive and AccountLoginBlocked), and returns ErrPATOwnerNotActive when
// the account is gone or no longer usable. Without this a cache hit judged
// only the token row: suspending, deactivating or deprovisioning a user
// stopped their PATs on the cache-hit path only if the credential sweep that
// marks every PAT revoked succeeded, and a failed sweep (which skips the
// cache eviction too) left the token authenticating for up to validTokenTTL
// on every replica holding it. The machine-token re-check has had the same
// owner gate since #2518 (ErrMachineIdentityNotActive). The owner is read in
// the same statement as the token (GetPersonalAccessTokenWithOwnerByHash), so
// a cache hit is still one storage read. A failed read is returned as-is, so
// the caller refuses the request as indeterminate (CACHE-FAILCLOSED-1) rather
// than serving the cached principal.
func (c *KeyorixCore) CurrentPATRestriction(ctx context.Context, raw string) (*PATRestriction, error) {
	restriction, _, err := c.CurrentPATAccess(ctx, raw)
	return restriction, err
}

// CurrentPATAccess is CurrentPATRestriction plus the owning account's current
// AccountState from the same read, so a PAT cache hit can refresh
// AccountState/Restricted the way a session cache hit does (#5780): a
// restricting change made on another replica never reaches this replica's
// cache, and the cached owner snapshot would otherwise stay unrestricted for
// up to validTokenTTL.
func (c *KeyorixCore) CurrentPATAccess(ctx context.Context, raw string) (*PATRestriction, string, error) {
	pat, owner, err := c.storage.GetPersonalAccessTokenWithOwnerByHash(ctx, sha256Hex(raw))
	if err != nil {
		if credentialRowGone(err) {
			// CRED-CACHE-REVOKE-1: a deleted PAT row (the retention purge, or
			// any out-of-band delete) is a definitive deny, like revoked.
			return nil, "", fmt.Errorf("%w: token not found", ErrPATRevoked)
		}
		return nil, "", err
	}
	if pat.Revoked {
		return nil, "", ErrPATRevoked
	}
	if IsPATExpired(pat, c.authEffectiveNow()) {
		return nil, "", ErrPATExpired
	}
	if !owner.Found {
		return nil, "", fmt.Errorf("%w: owner not found", ErrPATOwnerNotActive)
	}
	if !accountUsableFromRow(pat.UserID, owner.IsActive, owner.AccountState) {
		return nil, "", fmt.Errorf("%w: account_state %q", ErrPATOwnerNotActive, owner.AccountState)
	}
	return patRestrictionFrom(pat), owner.AccountState, nil
}

// patRestrictionFrom builds the request-time restriction for a token, or nil when
// the token is unrestricted (no scopes and no project confinement).
func patRestrictionFrom(pat *models.PersonalAccessToken) *PATRestriction {
	scopes := DecodePATScopes(pat.Scopes)
	cidrs := DecodePATCIDRs(pat.AllowedCIDRs)
	if len(scopes) == 0 && pat.ProjectScope == 0 && pat.EnvironmentScope == 0 && len(cidrs) == 0 {
		return nil
	}
	return &PATRestriction{Permissions: scopes, ProjectID: pat.ProjectScope, EnvironmentID: pat.EnvironmentScope, AllowedCIDRs: cidrs}
}
