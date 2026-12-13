// secret_schedule.go — temporal access policy enforcement for secrets.
//
// A SecretAccessSchedule row pins a secret's read window to specific days of
// the week and hours of the day (expressed in a configurable IANA timezone).
// When a schedule exists, reads outside the window are rejected with
// ErrAccessOutsideSchedule (HTTP 403 at the handler layer).
//
// Fail-closed rule: a stored row the check cannot interpret (a timezone that
// cannot be loaded, a malformed or out-of-range AllowedDays entry) denies the read
// with ErrScheduleUnenforceable. SetSecretSchedule validates both fields, so such
// a row means tampering or a write that bypassed validation; treating it as "no
// restriction" would open the secret to exactly the window it was meant to close.
// The server binary embeds the zone database (time/tzdata), so a minimal image
// without /usr/share/zoneinfo still loads every valid zone.
package core

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ErrAccessOutsideSchedule is returned when a permission-checked secret read
// occurs outside the secret's configured temporal access window.
var ErrAccessOutsideSchedule = errors.New("secret access is not permitted outside the configured time window")

// ErrScheduleUnenforceable is the refusal for a stored schedule that cannot be
// evaluated (see the file comment). It wraps ErrAccessOutsideSchedule, so every
// existing classification of that refusal (403, read-denial mapping) applies, and
// callers that need to tell the two apart can match this one. Its text names no
// stored value.
var ErrScheduleUnenforceable = fmt.Errorf("the secret's access schedule cannot be evaluated, so access is denied: %w", ErrAccessOutsideSchedule)

// checkSecretAccessSchedule returns ErrAccessOutsideSchedule when the secret
// has a schedule and the current time falls outside the allowed window.
// Returns nil if no schedule is configured or the current time is within it.
func (c *KeyorixCore) checkSecretAccessSchedule(ctx context.Context, secretNodeID uint) error {
	return checkSecretAccessScheduleWith(ctx, secretNodeID, c.storage.GetSecretAccessSchedule, c.now())
}

// scheduleLoader reads a secret's access schedule: storage.GetSecretAccessSchedule,
// or (latest-version value read, PERF-FIX-4) a loader backed by
// GetSecretScheduleAndLatestVersion. Same contract: nil, nil = no schedule.
type scheduleLoader func(ctx context.Context, secretNodeID uint) (*models.SecretAccessSchedule, error)

// checkSecretAccessScheduleWith is checkSecretAccessSchedule with the schedule
// read supplied by the caller; the decision is the same. now is the core's clock
// reading (c.now()), never the wall clock, so an injected clock decides the window.
func checkSecretAccessScheduleWith(ctx context.Context, secretNodeID uint, load scheduleLoader, now time.Time) error {
	sched, err := load(ctx, secretNodeID)
	if err != nil || sched == nil {
		return err // nil schedule = no restriction
	}
	err = enforceSchedule(sched, now)
	if errors.Is(err, ErrScheduleUnenforceable) {
		noteScheduleUnenforceable(secretNodeID, err, now)
	}
	return err
}

// scheduleUnenforceableError is ErrScheduleUnenforceable with the cause attached for
// the server's log line. Its text is the sentinel's, so nothing a caller or a response
// shows changes, and it names no stored value.
type scheduleUnenforceableError struct {
	sentinel error
	cause    string
}

func (e *scheduleUnenforceableError) Error() string { return e.sentinel.Error() }

func (e *scheduleUnenforceableError) Unwrap() error { return e.sentinel }

func unenforceable(cause string) error {
	return &scheduleUnenforceableError{sentinel: ErrScheduleUnenforceable, cause: cause}
}

// scheduleUnenforceableCause is the fixed cause text of err, for the log line.
func scheduleUnenforceableCause(err error) string {
	if e, ok := errors.AsType[*scheduleUnenforceableError](err); ok {
		return e.cause
	}
	return "unknown cause"
}

// enforceSchedule is the pure time-check logic (separated for unit testing).
func enforceSchedule(sched *models.SecretAccessSchedule, now time.Time) error {
	// The window SetSecretSchedule would have accepted (validateScheduleParams): a
	// row outside it was written around that check, and `hour < start` with a start
	// of -1 would otherwise read as an all-day grant.
	if sched.StartHour < 0 || sched.StartHour > 23 || sched.EndHour < 1 || sched.EndHour > 24 || sched.EndHour <= sched.StartHour {
		return unenforceable("start_hour/end_hour outside what the API accepts")
	}
	loc, err := time.LoadLocation(sched.Timezone)
	if err != nil {
		return unenforceable("unknown time zone")
	}
	local := now.In(loc)

	// Check day of week.
	if sched.AllowedDays != "*" {
		weekday := int(local.Weekday()) // 0=Sun, 1=Mon, …, 6=Sat
		// Convert to ISO 8601: Mon=1 … Sun=7
		isoDay := weekday
		if isoDay == 0 {
			isoDay = 7
		}
		allowed := false
		// Every entry is parsed before the verdict, so a bad entry beside a
		// matching one still refuses.
		for part := range strings.SplitSeq(sched.AllowedDays, ",") {
			d, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || d < 1 || d > 7 {
				return unenforceable("malformed allowed_days")
			}
			if d == isoDay {
				allowed = true
			}
		}
		if !allowed {
			return ErrAccessOutsideSchedule
		}
	}

	// Check hour window [StartHour, EndHour).
	hour := local.Hour()
	if hour < sched.StartHour || hour >= sched.EndHour {
		return ErrAccessOutsideSchedule
	}
	return nil
}

// GetSecretSchedule returns the access schedule for secretID, or nil if none exists.
func (c *KeyorixCore) GetSecretSchedule(ctx context.Context, secretID uint) (*models.SecretAccessSchedule, error) {
	return c.storage.GetSecretAccessSchedule(ctx, secretID)
}

// ErrSecretScheduleChangedConcurrently: SetSecretSchedule classified the write from a
// read outside its transaction and the transaction found the other answer (a
// concurrent set or delete on the same secret). The transaction rolled back; the
// call is retried once with the direction it found; when the retry finds the
// other answer again the call returns it (wrapped), nothing set, and the HTTP
// handler answers 409.
var ErrSecretScheduleChangedConcurrently = errors.New("secret access schedule changed concurrently")

// SetSecretSchedule validates and upserts a temporal access schedule for secretID.
//
// A transport that tagged ctx (WithMutationAuditActor) gets the secret.schedule_set
// row written inside the write's transaction (AUDIT-CONNECT-FAILCLOSED-1). A secret
// with no schedule is readable at any time, so the direction depends on what is
// there: the FIRST schedule only narrows (nobody gains a read), a revocation whose
// row is owed (withAuditedOrOwedMutation); REPLACING a schedule may widen the
// window, so it fails closed (withAuditedMutation). A replacement is not compared
// window by window: every replacement is the fail-closed one, also when the new
// window is narrower. When the current schedule cannot be read the write is
// treated as the replacement. The transaction takes secretScheduleLockKey(secretID)
// first and re-reads, so two concurrent first sets cannot both run as the
// narrowing one. Untagged callers get the write with no audit row, as before.
func (c *KeyorixCore) SetSecretSchedule(ctx context.Context, secretID uint, days string, startHour, endHour int, timezone string) (*models.SecretAccessSchedule, error) {
	if err := validateScheduleParams(days, startHour, endHour, timezone); err != nil {
		return nil, err
	}
	sched := &models.SecretAccessSchedule{
		SecretNodeID: secretID,
		AllowedDays:  days,
		StartHour:    startHour,
		EndHour:      endHour,
		Timezone:     timezone,
	}
	actor, tagged := mutationAuditActorFromContext(ctx)
	if !tagged {
		if err := c.storage.SetSecretAccessSchedule(ctx, sched); err != nil {
			return nil, err
		}
		return sched, nil
	}
	replaces := true
	if cur, err := c.storage.GetSecretAccessSchedule(ctx, secretID); err == nil {
		replaces = cur != nil
	}
	for attempt := 0; ; attempt++ {
		err := c.withAuditedOrOwedMutation(ctx, replaces, func(tx storage.Storage, tgt auditTarget) error {
			if err := lockNamedKeysInTxOn(ctx, tx, secretScheduleLockKey(secretID)); err != nil {
				return err
			}
			cur, err := tx.GetSecretAccessSchedule(ctx, secretID)
			if err != nil {
				return err
			}
			if (cur != nil) != replaces {
				return ErrSecretScheduleChangedConcurrently
			}
			if err := tx.SetSecretAccessSchedule(ctx, sched); err != nil {
				return err
			}
			c.logSecretScheduleSetOn(ctx, tgt, tx, actor, secretID, replaces)
			return nil
		})
		if errors.Is(err, ErrSecretScheduleChangedConcurrently) {
			if attempt == 0 {
				replaces = !replaces
				continue
			}
			return nil, fmt.Errorf("the access schedule of secret %d is changing concurrently; nothing was set, retry: %w", secretID, err)
		}
		if err != nil {
			return nil, err
		}
		return sched, nil
	}
}

// secretScheduleLockKey is the in-transaction named lock serializing the
// schedule sets of one secret, so "does it already have a schedule" is decided
// against the state the previous set committed.
func secretScheduleLockKey(secretID uint) string {
	return fmt.Sprintf("secret-schedule:%d", secretID)
}

// DeleteSecretSchedule removes the temporal access schedule for secretID (idempotent).
//
// A transport that tagged ctx (WithMutationAuditActor) gets the
// secret.schedule_deleted row written inside the delete's transaction, fail closed
// (AUDIT-CONNECT-FAILCLOSED-1): a secret with no schedule is readable at any time,
// so the delete widens the read window and must not commit without its row. The
// transaction takes secretScheduleLockKey(secretID) and re-reads. Deleting no
// schedule stays idempotent and still writes its row (the request is audited
// either way, as the transport did before), saying nothing was set; during an
// audit outage it is refused like the real delete, which changes nothing.
// Untagged callers get the delete with no audit row, as before.
func (c *KeyorixCore) DeleteSecretSchedule(ctx context.Context, secretID uint) error {
	actor, tagged := mutationAuditActorFromContext(ctx)
	if !tagged {
		return c.storage.DeleteSecretAccessSchedule(ctx, secretID)
	}
	return c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := lockNamedKeysInTxOn(ctx, tx, secretScheduleLockKey(secretID)); err != nil {
			return err
		}
		cur, err := tx.GetSecretAccessSchedule(ctx, secretID)
		if err != nil {
			return err
		}
		if cur != nil {
			if err := tx.DeleteSecretAccessSchedule(ctx, secretID); err != nil {
				return err
			}
		}
		c.logSecretScheduleDeletedOn(ctx, tgt, tx, actor, secretID, cur != nil)
		return nil
	})
}

// LogSecretScheduleSet/LogSecretScheduleDeleted record a temporal access
// schedule create/update/delete (F5, audit-completeness campaign) --
// standalone methods since SetSecretSchedule/DeleteSecretSchedule take no
// actor parameter, same reasoning as LogRoleCreated/LogRoleUpdated/
// LogRoleDeleted (audit.go). A schedule restricts WHEN a secret can be read,
// so changing it is a real access-control change worth a trail.
//
// LogSecretScheduleSet is for an untagged SetSecretSchedule caller; a caller that
// tags ctx with WithMutationAuditActor gets the row from SetSecretSchedule itself
// and must not write it again.
func (c *KeyorixCore) LogSecretScheduleSet(ctx context.Context, actorID, secretID uint) {
	sid := secretID
	c.writeAuditEventFull(ctx, EventSecretScheduleSet, actorPtr(actorID), &sid, nil, "",
		fmt.Sprintf("access schedule set for %s", c.auditRef(ctx, c.storage, auditKindSecret, secretID)))
}

// EventSecretScheduleSet is the audit event of a secret access schedule set.
const EventSecretScheduleSet = "secret.schedule_set"

func (c *KeyorixCore) logSecretScheduleSetOn(ctx context.Context, tgt auditTarget, st storage.Storage, actorID, secretID uint, replaced bool) {
	sid := secretID
	what := "set"
	if replaced {
		what = "replaced"
	}
	c.writeAuditEventFullOn(ctx, tgt, EventSecretScheduleSet, actorPtr(actorID), &sid, nil, "",
		fmt.Sprintf("access schedule %s for %s", what, c.auditRef(ctx, st, auditKindSecret, secretID)))
}

// LogSecretScheduleDeleted is for an untagged DeleteSecretSchedule caller; a caller
// that tags ctx with WithMutationAuditActor gets the row from DeleteSecretSchedule
// itself and must not write it again.
func (c *KeyorixCore) LogSecretScheduleDeleted(ctx context.Context, actorID, secretID uint) {
	sid := secretID
	c.writeAuditEventFull(ctx, EventSecretScheduleDeleted, actorPtr(actorID), &sid, nil, "",
		fmt.Sprintf("access schedule deleted for %s", c.auditRef(ctx, c.storage, auditKindSecret, secretID)))
}

// EventSecretScheduleDeleted is the audit event of a secret access schedule delete.
const EventSecretScheduleDeleted = "secret.schedule_deleted"

func (c *KeyorixCore) logSecretScheduleDeletedOn(ctx context.Context, tgt auditTarget, st storage.Storage, actorID, secretID uint, existed bool) {
	sid := secretID
	desc := fmt.Sprintf("access schedule deleted for %s; the secret is readable at any time", c.auditRef(ctx, st, auditKindSecret, secretID))
	if !existed {
		desc = fmt.Sprintf("access schedule delete for %s: no schedule was set, nothing changed", c.auditRef(ctx, st, auditKindSecret, secretID))
	}
	c.writeAuditEventFullOn(ctx, tgt, EventSecretScheduleDeleted, actorPtr(actorID), &sid, nil, "", desc)
}

// validateScheduleParams checks the schedule parameters before persistence. Every
// refusal matches ErrValidation: the handler reflects a refusal's text to the caller by
// that sentinel, never by looking for these words in the text (a storage error's text
// can contain them too).
func validateScheduleParams(days string, startHour, endHour int, timezone string) error {
	if startHour < 0 || startHour > 23 {
		return validationErrorf("start_hour must be in [0, 23], got %d", startHour)
	}
	if endHour < 1 || endHour > 24 {
		return validationErrorf("end_hour must be in [1, 24], got %d", endHour)
	}
	if endHour <= startHour {
		return validationErrorf("end_hour (%d) must be greater than start_hour (%d)", endHour, startHour)
	}
	if _, err := time.LoadLocation(timezone); err != nil {
		return validationErrorf("invalid timezone %q: %w", timezone, err)
	}
	if days != "*" {
		// #G44: bound the string before splitting — 7 distinct days ("1,2,3,4,5,6,7")
		// need at most 13 characters; an unbounded caller-supplied string otherwise
		// drives an unbounded number of strconv.Atoi calls below.
		const maxAllowedDaysLen = 64
		if len(days) > maxAllowedDaysLen {
			return validationErrorf("days exceeds the maximum length of %d characters", maxAllowedDaysLen)
		}
		for part := range strings.SplitSeq(days, ",") {
			d, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || d < 1 || d > 7 {
				return validationErrorf("invalid day %q in days %q: must be integers 1–7 or \"*\"", strings.TrimSpace(part), days)
			}
		}
	}
	return nil
}
