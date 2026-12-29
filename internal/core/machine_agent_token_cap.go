// machine_agent_token_cap.go — the start-up step that brings agent tokens stored
// before the 90-day ceiling (INV-CORE-agent-token-lifetime-ceiling) under it
// (AGENT-TOKEN-CLAMP-1). The ceiling is enforced at mint time; without this step a
// token minted earlier with no expiry, or a longer one, kept authenticating.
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
