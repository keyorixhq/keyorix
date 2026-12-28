package core

import (
	"fmt"
	"time"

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
