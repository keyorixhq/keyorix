package fixture

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func NewRouter(r chi.Router, h http.HandlerFunc) {
	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/auth/tokens", h)
		r.With(Noop).Post("/auth/tokens", h)
		r.Delete("/auth/tokens/{id}", h)
		r.Get("/auth/tokens/expired", h)
		r.Delete("/auth/tokens/expired", h)
		r.Put("/auth/sessions/{id}", h) // not a token route: ignored
	})
}

func Noop(next http.Handler) http.Handler { return next }
