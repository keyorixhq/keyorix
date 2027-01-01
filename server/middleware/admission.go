package middleware

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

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

type admissionClassKey struct{}

// ClassifyAdmission records the request's ADR-142 admission class (narrowing,
// emergency, export or normal, internal/admission's table) in the context, by
// the chi route pattern the request will match under prefix. It decides
// nothing itself: PrincipalRateLimit reads it to give narrowing operations their
// own bucket, and Admission reads it to decide whether a slot is needed. Mount
// it on the prefix's router right after Authentication.
func ClassifyAdmission(routes chi.Routes, prefix string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.RoutePath != "" {
				path = rctx.RoutePath
			} else {
				path = strings.TrimPrefix(path, prefix)
			}
			pattern := routes.Find(chi.NewRouteContext(), r.Method, path)
			// A nested r.Route("/x", ...) registers its root as "/x/"; the table spells it "/x".
			if len(pattern) > 1 {
				pattern = strings.TrimSuffix(pattern, "/")
			}
			class := admission.Normal
			if pattern != "" {
				class = admission.ClassifyREST(r.Method, prefix+pattern)
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), admissionClassKey{}, class)))
		})
	}
}

// AdmissionClassFromContext returns the class ClassifyAdmission recorded, or
// Normal when it did not run.
func AdmissionClassFromContext(ctx context.Context) admission.Class {
	if c, ok := ctx.Value(admissionClassKey{}).(admission.Class); ok {
		return c
	}
	return admission.Normal
}
