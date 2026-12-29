package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// MaxMachineTokenLifetimeDays is the absolute upper bound on a machine token's
// expires_in_days (about 100 years). It is a sanity bound against overflow and
// unrepresentable timestamps, not a policy ceiling: a longer-lived credential is
// expressed with never_expires.
const MaxMachineTokenLifetimeDays = 36500

// DefaultMachineTokenLifetimeDays is the lifetime of a machine token issued without
// one (ADR-030, amendment 2026-12-24).
const DefaultMachineTokenLifetimeDays = 90

// MachineTokenExpiresAt turns a client-supplied expires_in_days and never_expires
// into the token's ExpiresAt (ADR-030, amendment 2026-12-24):
//
//   - expires_in_days 0 (absent; gRPC cannot tell the two apart) without
//     never_expires: DefaultMachineTokenLifetimeDays.
//   - expires_in_days N in 1..MaxMachineTokenLifetimeDays: N days.
//   - never_expires with expires_in_days 0: never expires (nil).
//   - never_expires with expires_in_days > 0: ErrInvalidInput (two contradicting lifetimes).
//
// A negative value or one above MaxMachineTokenLifetimeDays is ErrInvalidInput: it
// used to mint a non-expiring token (negative) or overflow time.AddDate into a
// timestamp storage and JSON cannot represent (huge). The HTTP and gRPC
// IssueMachineToken handlers both call this, so the rule has one source.
func MachineTokenExpiresAt(expiresInDays int64, neverExpires bool, now time.Time) (*time.Time, error) {
	if expiresInDays < 0 || expiresInDays > MaxMachineTokenLifetimeDays {
		return nil, fmt.Errorf("%w: expires_in_days must be between 1 and %d (0 or absent means %d days; use never_expires for a token that never expires)",
			ErrInvalidInput, MaxMachineTokenLifetimeDays, DefaultMachineTokenLifetimeDays)
	}
	if neverExpires {
		if expiresInDays != 0 {
			return nil, fmt.Errorf("%w: never_expires cannot be combined with expires_in_days", ErrInvalidInput)
		}
		return nil, nil
	}
	if expiresInDays == 0 {
		expiresInDays = DefaultMachineTokenLifetimeDays
	}
	// UTC: the callers pass time.Now(), and a host-zone value would be stored and returned in the
	// JSON response with the host offset.
	t := now.UTC().AddDate(0, 0, int(expiresInDays))
	return &t, nil
}

// machineTokenLifetimeNote words a stored token lifetime for its audit row.
func machineTokenLifetimeNote(expiresAt *time.Time) string {
	if expiresAt == nil {
		return "never expires"
	}
	return "expires " + expiresAt.UTC().Format(time.RFC3339)
}

// AgentMachineTokenMaxLifetimeDays is the fixed ceiling on the bearer token
// lifetime of a machine identity of type `agent` (FABLE-INFOSEC-MCP-1 D-D,
// owner decision 2026-12-25). Not configurable: an agent token is held by a
// process an LLM steers, so it is bounded like a session, not like a service.
const AgentMachineTokenMaxLifetimeDays = 90

// agentTokenLifetimeSkew absorbs the gap between the transport's clock, which
// MachineTokenExpiresAt reads, and core's (c.now) for the same request.
const agentTokenLifetimeSkew = time.Minute

// requireAgentTokenLifetime refuses an `agent` identity's token that never
// expires or expires more than AgentMachineTokenMaxLifetimeDays after now. It
// judges the lifetime the request asked for (params.ExpiresAt), before the
// issuer cap (F-042-1) may lower it, so never_expires is refused even when the
// issuing machine's own expiry would have bounded it. Identities of any other
// type are unaffected.
func requireAgentTokenLifetime(m *models.MachineIdentity, expiresAt *time.Time, now time.Time) error {
	if m.IdentityType != MachineTypeAgent {
		return nil
	}
	if expiresAt == nil {
		return fmt.Errorf("%w: a token for an agent identity must expire; never_expires is refused (at most %d days)",
			ErrInvalidInput, AgentMachineTokenMaxLifetimeDays)
	}
	if expiresAt.After(now.UTC().AddDate(0, 0, AgentMachineTokenMaxLifetimeDays).Add(agentTokenLifetimeSkew)) {
		return fmt.Errorf("%w: a token for an agent identity expires within %d days; expires_in_days must be between 1 and %d",
			ErrInvalidInput, AgentMachineTokenMaxLifetimeDays, AgentMachineTokenMaxLifetimeDays)
	}
	return nil
}

// Agent token cap: the start-up step that brings agent tokens stored
// before the 90-day ceiling (INV-CORE-agent-token-lifetime-ceiling) under it
// (AGENT-TOKEN-CLAMP-1). The ceiling is enforced at mint time; without this step a
// token minted earlier with no expiry, or a longer one, kept authenticating.

// EventMachineTokenLifetimeCapped is written once per agent token whose stored
// expiry the start-up step lowered to the ceiling.
const EventMachineTokenLifetimeCapped = "machine_identity.token_lifetime_capped"

// errAgentTokenCapNotAudited: a capped token's audit row was not persisted; the
// transaction rolls the caps back with it, so the next start retries.
var errAgentTokenCapNotAudited = errors.New("agent token lifetime cap event not recorded")

// errNoAgentTokenCapped ends the transaction when every candidate was already
// lowered (by another replica): nothing was written, so there is no event to
// record and withAuditedMutation's "no audit row" refusal must not apply.
var errNoAgentTokenCapped = errors.New("no agent token lowered")

// agentTokenLifetimeCap is the latest expiry an agent token created at createdAt
// may have: createdAt + AgentMachineTokenMaxLifetimeDays (the mint-time constant).
func agentTokenLifetimeCap(createdAt time.Time) time.Time {
	return createdAt.UTC().AddDate(0, 0, AgentMachineTokenMaxLifetimeDays)
}

type agentTokenToCap struct {
	cred  *models.MachineIdentityCredential
	m     *models.MachineIdentity
	capAt time.Time
}

// CapAgentTokenLifetimes lowers the expiry of every non-revoked token of an
// `agent` identity that never expires, or expires later than created_at +
// AgentMachineTokenMaxLifetimeDays, to that bound, and writes one
// EventMachineTokenLifetimeCapped row per lowered token in the same transaction.
// A token whose bound is already past is expired from then on. It returns how
// many tokens it lowered.
//
// Idempotent and safe on several replicas at once: each row is lowered by a
// conditional UPDATE (expires_at IS NULL OR expires_at > bound), so a second run,
// or a replica that loses the race for a row, matches nothing for that row and
// writes no event. Tokens of other identity types, revoked tokens and tokens
// already within the bound or already expired are not touched. On any error
// nothing is committed and the next start retries.
func (c *KeyorixCore) CapAgentTokenLifetimes(ctx context.Context) (int, error) {
	identities, err := c.storage.ListAllMachineIdentities(ctx)
	if err != nil {
		return 0, fmt.Errorf("list machine identities: %w", err)
	}
	agents := make(map[uint]*models.MachineIdentity)
	for _, m := range identities {
		if m.IdentityType == MachineTypeAgent {
			agents[m.ID] = m
		}
	}
	if len(agents) == 0 {
		return 0, nil
	}
	creds, err := c.storage.ListActiveMachineIdentityCredentials(ctx)
	if err != nil {
		return 0, fmt.Errorf("list machine credentials: %w", err)
	}
	now := c.now().UTC()
	var todo []agentTokenToCap
	for _, cred := range creds {
		m, ok := agents[cred.MachineIdentityID]
		if !ok || cred.Revoked {
			continue
		}
		capAt := agentTokenLifetimeCap(cred.CreatedAt)
		if cred.ExpiresAt != nil && (!cred.ExpiresAt.After(capAt) || !cred.ExpiresAt.After(now)) {
			continue // within the bound, or already expired
		}
		todo = append(todo, agentTokenToCap{cred: cred, m: m, capAt: capAt})
	}
	if len(todo) == 0 {
		return 0, nil
	}
	capped := 0
	err = c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		done := make([]agentTokenToCap, 0, len(todo))
		for _, t := range todo {
			ok, err := tx.CapMachineIdentityCredentialExpiry(ctx, t.cred.ID, t.capAt)
			if err != nil {
				return fmt.Errorf("cap token %d of agent identity %d: %w", t.cred.ID, t.m.ID, err)
			}
			if ok {
				done = append(done, t)
			}
		}
		if len(done) == 0 {
			return errNoAgentTokenCapped
		}
		// The events last (#4971): the audit writes are the last statements of the
		// transaction, and a refused event rolls every cap back with it.
		for _, t := range done {
			if !c.logAgentTokenCappedOn(ctx, tgt, t) {
				return errAgentTokenCapNotAudited
			}
		}
		capped = len(done)
		return nil
	})
	if errors.Is(err, errNoAgentTokenCapped) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return capped, nil
}

// ReconcileAgentTokenLifetimes is CapAgentTokenLifetimes for server start-up: it
// logs the outcome and never stops the start. A failure is logged as an ERROR and
// retried at the next start (the caps and their events commit together or not at
// all).
func (c *KeyorixCore) ReconcileAgentTokenLifetimes(ctx context.Context) {
	n, err := c.CapAgentTokenLifetimes(ctx)
	if err != nil {
		log.Printf("ERROR: agent token lifetime cap: could not lower stored agent tokens to the %d-day ceiling "+
			"(nothing changed; retried at the next start). Tokens issued before the ceiling may still authenticate "+
			"past it: rotate them by hand (docs/UPGRADING.md, agent token ceiling). Cause: %v",
			AgentMachineTokenMaxLifetimeDays, err)
		return
	}
	if n > 0 {
		log.Printf("agent token lifetime cap: lowered %d stored agent token(s) to at most %d days after issuance "+
			"(one %s audit event each)", n, AgentMachineTokenMaxLifetimeDays, EventMachineTokenLifetimeCapped)
	}
}

func (c *KeyorixCore) logAgentTokenCappedOn(ctx context.Context, tgt auditTarget, t agentTokenToCap) bool {
	pid := t.m.ProjectID
	desc := fmt.Sprintf("%s; token %q (id %d) was %s, now %s (agent tokens last at most %d days)",
		machineEventDescription(EventMachineTokenLifetimeCapped, t.m), t.cred.Name, t.cred.ID,
		machineTokenLifetimeNote(t.cred.ExpiresAt), machineTokenLifetimeNote(&t.capAt), AgentMachineTokenMaxLifetimeDays)
	return c.writeAuditEventFullOn(WithActorType(ctx, ActorTypeSystem), tgt, EventMachineTokenLifetimeCapped, nil, nil, &pid, "", desc)
}
