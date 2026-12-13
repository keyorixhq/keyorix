package authzdiff

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
)

// Outcome is the single vocabulary every layer is mapped into (OUTCOMES.md).
type Outcome string

const (
	Allowed Outcome = "allowed"
	Denied  Outcome = "denied"
	Other   Outcome = "other"
	// PreconditionFailed: the caller is authorized, the request is well formed,
	// and the operation is refused because the caller's own account state does
	// not allow it ("MFA is not enabled", "no pending MFA enrolment"). It is a
	// business-rule refusal, not an authorization one: the model says it only for
	// the ops whose requirement is account-state (requirement.accountState), and
	// restOutcome reports it only for the messages the op names in
	// opSpec.preconditionMsgs. It is deliberately NOT Denied, so an op that must
	// answer 400 cannot hide a 403 (or a 200) behind the same vocabulary.
	PreconditionFailed Outcome = "precondition-failed"
	// ModelNA: the case is outside the reference model's domain (Oracle 2 not applied).
	ModelNA Outcome = "n/a"
)

// result is one leg's mapped outcome plus a NON-SENSITIVE detail for the
// report: an HTTP status, a gRPC code, or a core error's sentinel class —
// never a body, a message carrying values, or a request.
type result struct {
	Outcome Outcome
	Detail  string
}

// coreOutcome maps a core error by identity only (OUTCOMES.md, core row).
// errAdminAuthorityRequired is a typed permission sentinel (#5313), so it is
// Denied through ErrPermissionDenied like every other typed refusal.
func coreOutcome(err error) result {
	switch {
	case err == nil:
		return result{Allowed, "nil"}
	case errors.Is(err, core.ErrPermissionDenied):
		return result{Denied, "ErrPermissionDenied"}
	case errors.Is(err, core.ErrBreakGlassListForbidden):
		return result{Denied, "ErrBreakGlassListForbidden"}
	case errors.Is(err, core.ErrAccessOutsideSchedule):
		return result{Denied, "ErrAccessOutsideSchedule"}
	case errors.Is(err, core.ErrConnectRefNotPermitted):
		return result{Denied, "ErrConnectRefNotPermitted"}
	case errors.Is(err, core.ErrAccessRequestNotFound):
		return result{Denied, "ErrAccessRequestNotFound"}
	case errors.Is(err, core.ErrSecretRefNotFound):
		// Template render (TMPL-002/#181): a reference to a secret the caller cannot read gets the
		// same not-found refusal as a missing one, so the refusal does not confirm the secret exists.
		// Every harness reference names a fixture secret that does exist, so here it is a denial.
		return result{Denied, "ErrSecretRefNotFound"}
	case errors.Is(err, core.ErrConnectUnknownConnector):
		// ADR-082/ADR-096 "Connect" convention: a caller who may not reach a KNOWN connector is
		// refused with the unknown-connector error, so the refusal does not confirm the connector
		// exists. REST (502) and gRPC (FailedPrecondition) carry the same text and map to Denied above.
		return result{Denied, "ErrConnectUnknownConnector"}
	}
	return result{Other, "untyped-error"}
}

// restOutcome maps an HTTP status (OUTCOMES.md, REST row). existing reports
// that the addressed target was seeded (always true in this harness — the
// precondition that lets 404 mean "denied").
//
// preconditionMsgs are the 400 messages that mean "the caller's account state
// does not allow this" for the op being driven (opSpec.preconditionMsgs). A 400
// whose body carries one of them is PreconditionFailed; with none given (every
// op but the account-state ones) every 400 stays Other, so no other op's
// outcome can move.
func restOutcome(code int, body string, preconditionMsgs ...string) result {
	d := http.StatusText(code)
	switch {
	case code >= 200 && code < 300:
		return result{Allowed, d}
	case code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound:
		return result{Denied, d}
	case code == http.StatusBadGateway && strings.Contains(body, core.ErrConnectUnknownConnector.Error()):
		return result{Denied, "502-connect-collapse"}
	case code == http.StatusBadRequest && slices.ContainsFunc(preconditionMsgs, func(m string) bool { return strings.Contains(body, m) }):
		return result{PreconditionFailed, d}
	}
	return result{Other, d}
}

// grpcInvalidTokenLimiterMsg is the EXACT message the per-IP invalid-token
// brute-force limiter returns on gRPC (grpcAuthFailure,
// server/grpc/interceptors/auth.go: `status.Error(codes.ResourceExhausted,
// "too many invalid token attempts")`). Keep in sync with that string.
const grpcInvalidTokenLimiterMsg = "too many invalid token attempts"

// grpcInvalidTokenLimited reports whether err is the per-IP invalid-token
// brute-force limiter's refusal (grpcAuthFailure, PAT-003's gRPC mirror). It
// matches the message EXACTLY so the OTHER codes.ResourceExhausted producers —
// an oversized secret value (core.SecretValueTooLargeError, surfaced by
// services/secret_service.go) and the per-principal audit-stream cap
// (services/audit_service.go) — are NOT absorbed and still map to Other via
// grpcOutcome.
//
// This matters because the harness drives every leg from ONE constant bufconn
// peer, so that limiter's process-global per-IP bucket (burst
// grpcTokenAuthFailureBurst, 1/s refill, see
// server/grpc/interceptors/rate_limit.go) is shared across cases — it is NOT
// reset by the fresh-store-per-iteration isolation, because it lives in the
// interceptor package, not the store. A rejected token (e.g. a suspended
// principal's) spends the bucket, and a LATER case's probe then comes back
// ResourceExhausted. That answer says nothing about authorization, so the leg
// is recorded n/a, exactly as seq_run_test.go's execRead already does for the
// sequence driver. (Fuzz-corpus issue #118.)
func grpcInvalidTokenLimited(err error) bool {
	if err == nil {
		return false
	}
	st, ok := status.FromError(err)
	return ok && st.Code() == codes.ResourceExhausted && st.Message() == grpcInvalidTokenLimiterMsg
}

// grpcOutcome maps a gRPC error (OUTCOMES.md, gRPC row).
func grpcOutcome(err error) result {
	if err == nil {
		return result{Allowed, "OK"}
	}
	st, _ := status.FromError(err)
	switch st.Code() {
	case codes.Unauthenticated, codes.PermissionDenied, codes.NotFound:
		return result{Denied, st.Code().String()}
	case codes.FailedPrecondition:
		if strings.Contains(st.Message(), core.ErrConnectUnknownConnector.Error()) {
			return result{Denied, "FailedPrecondition-connect-collapse"}
		}
	}
	return result{Other, st.Code().String()}
}
