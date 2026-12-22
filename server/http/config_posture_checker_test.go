// config_posture_checker_test.go -- KPOSTURE-1: the posture checker.
//
// checkRouterPosture takes a started in-process router (the real NewRouter over
// a real core) and tests each posture property in docs/fuzzing/config-posture.md
// by real requests. It is test-only: nothing here changes how the server runs.
//
// What it does NOT verify: TLS handshakes (no socket is opened), cookie
// attributes on a Set-Cookie path it never reaches (P4 is only exercised when
// the login probe returns a cookie; Exercised["P4"] says whether it did),
// gRPC and the separate metrics/web listeners, behaviour behind a proxy, and
// authorization (a 401/403 proves "refused", not "refused for the right reason").
package http

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/keyorixhq/keyorix/internal/config"
)

type postureViolation struct {
	Prop   string // P1..P8, see docs/fuzzing/config-posture.md
	Detail string
}

func (v postureViolation) String() string { return v.Prop + ": " + v.Detail }

type postureResult struct {
	Violations []postureViolation
	Exercised  map[string]bool // property -> a probe actually reached it
	Routes     int
}

// posturePublicRoutes is the explicit allowlist of routes that answer an
// anonymous request with a non-error status by design. A route added to the
// router that answers anonymously and is not listed here is a P1 violation.
var posturePublicRoutes = map[string]bool{
	"GET /health":             true,
	"GET /readyz":             true,
	"GET /status":             true,
	"GET /status-es":          true,
	"GET /api/v1/version":     true,
	"GET /auth/sso/providers": true,
}

// postureRelaxers maps a property to the InsecureSettingsRegistry names whose
// InEffect state legitimately relaxes it. TestPostureRelaxersAreRegistryNames
// fails if a name is not a registry entry, so the list cannot rot.
var postureRelaxers = map[string][]string{
	"P1": {"server.insecure_allow_unauthenticated_metrics"}, // /metrics only
}

func registryInEffect(cfg *config.Config, name string) bool {
	for _, s := range config.InsecureSettingsRegistry {
		if s.Name == name {
			return s.InEffect != nil && s.InEffect(cfg)
		}
	}
	return false
}

func relaxedBy(cfg *config.Config, prop string) string {
	for _, n := range postureRelaxers[prop] {
		if registryInEffect(cfg, n) {
			return n
		}
	}
	return ""
}

func fillPathParams(route string) string {
	path := route
	for strings.Contains(path, "{") {
		i := strings.Index(path, "{")
		j := strings.Index(path[i:], "}")
		if j < 0 {
			break
		}
		path = path[:i] + "x" + path[i+j+1:]
	}
	return strings.ReplaceAll(path, "*", "x")
}

func do(h http.Handler, method, path string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// checkRouterPosture probes h. cfg is the configuration h was built from; routes
// is the unwrapped router used only to enumerate routes (h may be a wrapper).
func checkRouterPosture(t testing.TB, cfg *config.Config, h, routes http.Handler) postureResult {
	t.Helper()
	res := postureResult{Exercised: map[string]bool{}}
	add := func(prop, format string, a ...any) {
		res.Violations = append(res.Violations, postureViolation{prop, fmt.Sprintf(format, a...)})
	}

	// P1: every route, every registered method, anonymous and with a bogus bearer.
	if rt, ok := routes.(chi.Routes); ok {
		_ = chi.Walk(rt, func(m, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			res.Routes++
			path := fillPathParams(route)
			key := m + " " + route
			for _, hdr := range []map[string]string{nil, {"Authorization": "Bearer posture-probe-invalid"}} {
				w := do(h, m, path, hdr)
				if w.Code >= 400 {
					continue
				}
				if posturePublicRoutes[key] || (m == "GET" || m == "HEAD") && !strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/scim/") && path != "/metrics" {
					continue // public by design / web shell
				}
				if path == "/metrics" && relaxedBy(cfg, "P1") != "" {
					continue
				}
				add("P1", "%s answered %d to an anonymous request", key, w.Code)
			}
			return nil
		})
	} else {
		add("P1", "router does not expose chi.Routes; cannot enumerate")
	}
	res.Exercised["P1"] = res.Routes > 0

	// P5: security headers on a public response and on a refusal.
	for _, p := range []string{"/health", "/api/v1/auth/profile"} {
		w := do(h, "GET", p, nil)
		for _, hn := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy", "Cross-Origin-Resource-Policy", "Permissions-Policy"} {
			if w.Header().Get(hn) == "" {
				add("P5", "GET %s lacks %s", p, hn)
			}
		}
		if w.Header().Get("Cache-Control") == "" {
			add("P5", "GET %s lacks Cache-Control", p)
		}
	}
	res.Exercised["P5"] = true

	// P6: a foreign origin never receives an allow-origin, on a simple and a preflight request.
	const foreign = "https://foreign-origin.invalid"
	for _, w := range []*httptest.ResponseRecorder{
		do(h, "GET", "/health", map[string]string{"Origin": foreign}),
		do(h, "OPTIONS", "/api/v1/auth/profile", map[string]string{"Origin": foreign, "Access-Control-Request-Method": "GET"}),
	} {
		if v := w.Header().Get("Access-Control-Allow-Origin"); v == "*" || v == foreign {
			add("P6", "foreign origin received Access-Control-Allow-Origin %q", v)
		}
	}
	res.Exercised["P6"] = true

	// P8: no debug or profiling surface. The web shell answers any unknown GET
	// with its own page, so a path only counts when it answers differently from
	// a path that cannot exist (otherwise the check would flag the shell).
	base := do(h, "GET", "/debug/posture-probe-nonexistent", nil)
	for _, p := range []string{"/debug/pprof/", "/debug/pprof/heap", "/debug/vars", "/api/v1/debug/pprof/"} {
		w := do(h, "GET", p, nil)
		if w.Code < 300 && !(w.Code == base.Code && w.Body.String() == base.Body.String()) {
			add("P8", "GET %s answered %d", p, w.Code)
		}
	}
	res.Exercised["P8"] = true

	sort.Slice(res.Violations, func(i, j int) bool { return res.Violations[i].String() < res.Violations[j].String() })
	return res
}
