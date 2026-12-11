// mfa_code_not_accepted.go — the answer of POST /auth/mfa/verify when the code does
// not complete the login (AUDIT-OUTAGE-FOLLOWUP-1 item 2).
package handlers

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// codeNotAcceptedMessage is neutral on purpose: the same answer goes to a wrong code
// and to a correct one whose login was denied after it matched (a storage fault, a
// refused login row, #5098), so it must not say the code was wrong.
const codeNotAcceptedMessage = "Code not accepted."

// sendCodeNotAccepted answers a second factor that did not complete the login: 401
// with codeNotAcceptedMessage and, when user is known and the lockout is enabled,
// the account's lockout status (core.LoginLockoutStatusFor): the attempts left and
// how long the lock they lead to lasts, or, when locked, the time left, with
// Retry-After. user is nil when the challenge was invalid or the refusal came
// before the lockout gate; nothing is counted then and nothing is shown. This step
// is reached only after the password was verified, so the status names no account
// the caller could not already sign in to with a password.
func (h *AuthHandler) sendCodeNotAccepted(w http.ResponseWriter, user *models.User) {
	st, ok := h.coreService.LoginLockoutStatusFor(user)
	if !ok {
		sendError(w, "Unauthorized", codeNotAcceptedMessage, http.StatusUnauthorized, nil)
		return
	}
	if st.Locked {
		secs := int64(math.Ceil(st.RetryAfter.Seconds()))
		w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
		details := map[string]any{"retry_after_seconds": secs}
		if st.LockedUntil != nil {
			details["locked_until"] = st.LockedUntil.UTC().Format(time.RFC3339)
		}
		sendError(w, "Unauthorized", fmt.Sprintf("%s Sign-in to this account is locked; try again in %s.",
			codeNotAcceptedMessage, humanLockDuration(st.RetryAfter)), http.StatusUnauthorized, details)
		return
	}
	attempts := "attempts"
	if st.AttemptsRemaining == 1 {
		attempts = "attempt"
	}
	sendError(w, "Unauthorized", fmt.Sprintf("%s %d %s left before sign-in to this account is locked for %s.",
		codeNotAcceptedMessage, st.AttemptsRemaining, attempts, humanLockDuration(st.NextLockout)),
		http.StatusUnauthorized, map[string]any{
			"attempts_remaining": st.AttemptsRemaining,
			"lockout_seconds":    int64(math.Ceil(st.NextLockout.Seconds())),
		})
}

// humanLockDuration renders d rounded up to whole minutes (whole hours from an
// hour up when exact), or seconds below a minute.
func humanLockDuration(d time.Duration) string {
	plural := func(n int64, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	if d < time.Minute {
		return plural(max(int64(math.Ceil(d.Seconds())), 1), "second")
	}
	if d >= time.Hour && d%time.Hour == 0 {
		return plural(int64(d/time.Hour), "hour")
	}
	return plural(int64(math.Ceil(d.Minutes())), "minute")
}
