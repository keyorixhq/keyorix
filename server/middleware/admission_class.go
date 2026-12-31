package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/keyorixhq/keyorix/internal/admission"
)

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
