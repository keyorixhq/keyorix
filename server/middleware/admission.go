package middleware

import (
	"io"
	"net/http"
	"strconv"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
)

// admissionRefusedBody is the whole 503 body of an admission refusal (ADR-142
// section 6), a compile-time constant: it names no backend, lock or limit.
const admissionRefusedBody = `{"success":false,"error":"Overloaded","message":"` + admission.Message + `","code":503}` + "\n"

// Admission is the REST half of the ADR-142 per-replica in-flight limit. Mount
// it on /api/v1 after Authentication, ClassifyAdmission and PrincipalRateLimit:
// an unauthenticated request and an over-budget caller are answered before it
// and take no slot. It decides once, before the handler: a request over the
// limit waits at most server.admission.max_wait for a slot and is otherwise
// answered 503 Overloaded with Retry-After, without running the handler. An
// admitted request runs exactly as without the limit (its context is not
// touched); its slot is released when the handler returns, panics or not.
// Narrowing and emergency routes are never refused. A no-op unless
// server.admission.enabled.
func Admission(cfg *config.AdmissionConfig) func(http.Handler) http.Handler {
	l := admission.For(cfg)
	if l == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	retryAfter := strconv.Itoa(l.RetryAfterSeconds())
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if GetUserFromContext(r.Context()) == nil {
				next.ServeHTTP(w, r)
				return
			}
			release, refused := l.Admit(r.Context(), admission.HTTP, AdmissionClassFromContext(r.Context()))
			if refused != admission.Admitted {
				h := w.Header()
				h.Set(hdrContentType, mimeJSON)
				h.Set("Retry-After", retryAfter)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, admissionRefusedBody)
				return
			}
			defer release()
			next.ServeHTTP(w, r)
		})
	}
}
