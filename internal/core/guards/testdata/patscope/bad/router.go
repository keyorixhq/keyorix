package fixture

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

const TokensPath = "/auth/tokens" // #nosec G101 -- API path constant in a guard fixture, not a credential

func NewRouter(r chi.Router, h http.HandlerFunc) {
	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/auth/tokens", h)
		r.Post("/auth/tokens", h)
		r.Delete("/auth/tokens/{id}", h)
		// Forbidden: an update of an existing token's scope.
		r.Put("/auth/tokens/{id}", h)
		r.Patch(TokensPath+"/{id}", h)
		r.Method(http.MethodPut, "/auth/tokens/{id}/scope", h)
		r.Route("/auth", func(r chi.Router) {
			r.With(Noop).Post("/tokens/{id}/rescope", h) // allowed method, but nested route: POST is fine
			r.Handle("/tokens/{id}/any", h)
		})
		r.Put("/auth/sessions/{id}", h) // not a token route: ignored
	})
}

func Noop(next http.Handler) http.Handler { return next }
