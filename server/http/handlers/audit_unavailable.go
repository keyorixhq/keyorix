package handlers

import (
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/keyorixhq/keyorix/internal/core"
)

// auditUnavailableCode is the stable machine-readable error code (the envelope's
// "error" field) of a mutation refused because its audit row could not be
// recorded. Clients branch on it, never on the message.
const auditUnavailableCode = "audit_unavailable"

// auditUnavailableRetryAfterSeconds is the Retry-After a client is given. The
// outage is the audit store's, not the request's: nothing was changed, and a
// retry after a short pause is the right answer.
const auditUnavailableRetryAfterSeconds = 5

// sendAuditUnavailable answers a core.ErrMutationAuditUnavailable (a
// security-relevant mutation whose audit row could not be recorded, so its
// transaction rolled back) with 503, a Retry-After header and the stable code
// audit_unavailable, and reports whether it did. The message is the sentinel's
// own fixed text, never err.Error(): the wrapped cause names the audit event and
// the storage failure. Check it in a mutation handler's error branch before any
// other mapping, which would otherwise fall through to a bare 500.
//
// A core.PartialMutationError also unwraps to the sentinel but carries a body that
// says which half was applied; it is left to sendPartialMutation (check that
// first), so this reports false for it.
//
// A core.ErrLoginPostVerdict can unwrap to the sentinel too: a credential was
// verified, then the grant it earns could not be recorded with its audit row
// (#4718). That denial must read exactly like a wrong credential (#2740 option
// C), never as a 503 that would confirm a correct guess, so this reports false
// for it and the handler's post-verdict branch answers it.
func sendAuditUnavailable(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, core.ErrMutationAuditUnavailable) {
		return false
	}
	if _, partial := core.AsPartialMutationError(err); partial {
		return false
	}
	if errors.Is(err, core.ErrLoginPostVerdict) {
		return false
	}
	log.Printf("mutation refused, audit log unavailable (HTTP 503): %v", err)
	w.Header().Set("Retry-After", strconv.Itoa(auditUnavailableRetryAfterSeconds))
	// A withheld credential (#4963) committed: "nothing was changed" would be
	// wrong, so it gets its own sentence telling the admin to issue a new one.
	msg := core.MutationAuditUnavailableMessage
	if errors.Is(err, core.ErrCredentialDisplayUnrecorded) {
		msg = core.CredentialDisplayUnrecordedMessage
	}
	// A value read whose row was refused (G10): the value was withheld.
	if errors.Is(err, core.ErrValueReadUnrecorded) {
		msg = core.ValueReadUnrecordedMessage
	}
	sendError(w, auditUnavailableCode, msg, http.StatusServiceUnavailable, nil)
	return true
}
