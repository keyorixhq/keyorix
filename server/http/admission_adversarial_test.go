package http

// ADMISSION-TESTS-1: adversarial tests of the admission limit on the real router.

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
)

// admHTTPMetric returns the sum of every series of name whose labels include
// labels (0 when none exists yet).
func admHTTPMetric(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	var sum float64
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	next:
		for _, m := range mf.GetMetric() {
			got := map[string]string{}
			for _, lp := range m.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
			for k, v := range labels {
				if got[k] != v {
					continue next
				}
			}
			if c := m.GetCounter(); c != nil {
				sum += c.GetValue()
			} else {
				sum += m.GetGauge().GetValue()
			}
		}
	}
	return sum
}

// saturate holds every normal slot of l and keeps its wait queue full with
// normal-class waiters until the test ends, so any request that needs a slot is
// refused (queue_full, or timeout in the instant a waiter re-parks). The waiters
// come from the gRPC side (one limit for both transports), so their own timeouts
// never move an http series a test counts.
func saturate(t *testing.T, l *admission.Limiter, slots, waiters int) {
	t.Helper()
	holdSlots(t, l, admission.Normal, slots)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range waiters {
		wg.Go(func() {
			for ctx.Err() == nil {
				if rel, r := l.Admit(ctx, admission.GRPC, admission.Normal); r == admission.Admitted {
					rel()
					t.Error("a parked normal waiter was admitted while every slot is held")
					return
				}
			}
		})
	}
	t.Cleanup(func() { cancel(); wg.Wait() })
}

var admChiParam = regexp.MustCompile(`\{[^}]+\}`)

// concretePath turns a chi pattern into a request path with ids that name no row.
func concretePath(pattern string) string {
	p := admChiParam.ReplaceAllString(pattern, "999999")
	return strings.ReplaceAll(p, "*", "x")
}

// admissionOutsideRoutes are the /api/v1 routes a request reaches with no
// principal, so the limit never asks for a slot (INV-HTTP-admission-probes-metrics-auth-outside).
// A route here is answered without a slot even when its class is Normal; each
// needs the reason it is outside the authenticated /api/v1 group.
var admissionOutsideRoutes = map[string]string{
	"GET /api/v1/version": "registered on the root router, before the /api/v1 group and its Authentication (router.go); ADR-142 keeps it outside",
}

// TestAdmission_EveryRouteFollowsItsTableClass walks every /api/v1 route of the
// real router with every slot held and the wait queue full. A route whose table
// class is narrowing or emergency is served and counted once in exempt_total; every
// other route, including each route with no table row, follows the documented
// Normal default (export rows their Export class): it is refused 503 Overloaded
// and counted once in refused_total under that class. No route is silently
// exempt, and the walk itself is checked to have found the ADR's exempt routes.
func TestAdmission_EveryRouteFollowsItsTableClass(t *testing.T) {
	c := admissionCore(t)
	auth := "Bearer " + createTestToken(t, c)
	router, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 1, MaxWaiting: 2, MaxWait: "1s"}, config.RateLimitConfig{})
	routes, ok := router.(chi.Routes)
	require.True(t, ok)
	saturate(t, l, 1, 2)

	type route struct{ method, pattern string }
	var normal, exempt []route
	require.NoError(t, chi.Walk(routes, func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if !strings.HasPrefix(pattern, "/api/v1/") {
			return nil
		}
		pattern = chiTrailingRoot.ReplaceAllString(pattern, "$1")
		if admission.ClassifyREST(method, pattern).Exempt() {
			exempt = append(exempt, route{method, pattern})
		} else {
			normal = append(normal, route{method, pattern})
		}
		return nil
	}))
	nTableExempt := 0
	for _, e := range admission.RESTTable() {
		if e.Class.Exempt() {
			nTableExempt++
		}
	}
	require.Equal(t, nTableExempt, len(exempt), "every exempt table row must be a registered route, and only those are exempt")
	require.Greater(t, len(normal), 100, "the walk found too few routes to mean anything")

	// Routes that need a slot first: they are refused, so no handler runs.
	var outside []string
	for _, rt := range normal {
		class := admission.ClassifyREST(rt.method, rt.pattern)
		want := "normal"
		if class == admission.Export {
			want = "export"
		}
		before := admHTTPMetric(t, "keyorix_admission_refused_total", map[string]string{"transport": "http", "class": want})
		exBefore := admHTTPMetric(t, "keyorix_admission_exempt_total", map[string]string{"transport": "http"})
		w := admissionDo(router, rt.method, concretePath(rt.pattern), auth, bodyFor(rt.method))
		key := rt.method + " " + rt.pattern
		if _, isOutside := admissionOutsideRoutes[key]; isOutside {
			require.NotEqual(t, http.StatusServiceUnavailable, w.Code, key)
			continue
		}
		if w.Code != http.StatusServiceUnavailable {
			outside = append(outside, key)
			continue
		}
		require.Equal(t, admissionOverloadedBody, w.Body.String(), key)
		require.Equal(t, before+1, admHTTPMetric(t, "keyorix_admission_refused_total", map[string]string{"transport": "http", "class": want}), "%s: one refusal counted under class %s", key, want)
		require.Equal(t, exBefore, admHTTPMetric(t, "keyorix_admission_exempt_total", map[string]string{"transport": "http"}), "%s is not exempt", key)
	}
	require.Empty(t, outside, "these routes need a slot by their class but were answered without one (silently exempt?)")

	for _, rt := range exempt {
		class := string(admission.ClassifyREST(rt.method, rt.pattern))
		before := admHTTPMetric(t, "keyorix_admission_exempt_total", map[string]string{"transport": "http", "class": class})
		refBefore := admHTTPMetric(t, "keyorix_admission_refused_total", map[string]string{"transport": "http"})
		w := admissionDo(router, rt.method, concretePath(rt.pattern), auth, bodyFor(rt.method))
		key := rt.method + " " + rt.pattern
		require.NotEqual(t, http.StatusServiceUnavailable, w.Code, "%s must never be refused: %s", key, w.Body.String())
		require.Equal(t, before+1, admHTTPMetric(t, "keyorix_admission_exempt_total", map[string]string{"transport": "http", "class": class}), "%s: counted once as %s", key, class)
		require.Equal(t, refBefore, admHTTPMetric(t, "keyorix_admission_refused_total", map[string]string{"transport": "http"}), key)
	}
}

func bodyFor(method string) string {
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return ""
	}
	return "{}"
}

// TestAdmission_LateResolvedVariantsOfExemptRoutes: for every narrowing and
// emergency route, requests whose route is resolved late (a trailing slash,
// upper case, a query string, a percent-encoded or doubled path, HEAD and
// OPTIONS) are sent to the real router twice: once with the limit off and once
// with every slot held and the queue full. Wherever the limit-off router reaches
// a handler, the saturated router must give the same answer, so no spelling of
// an exempt route that the router serves can be refused by admission. A variant
// the router does not route (its own 404 or 405) runs no handler either way.
func TestAdmission_LateResolvedVariantsOfExemptRoutes(t *testing.T) {
	c := admissionCore(t)
	auth := "Bearer " + createTestToken(t, c)
	offCfg := &config.Config{}
	off, err := NewRouter(offCfg, c)
	require.NoError(t, err)
	sat, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 1, MaxWaiting: 2, MaxWait: "1s"}, config.RateLimitConfig{})
	saturate(t, l, 1, 2)

	miss := admissionDo(off, http.MethodGet, "/api/v1/no-such-route-admission", auth, "")
	require.Equal(t, http.StatusNotFound, miss.Code)
	routerMiss := func(code int, body string) bool {
		return code == http.StatusMethodNotAllowed || (code == http.StatusNotFound && body == miss.Body.String())
	}

	var rows []string
	for k, e := range admission.RESTTable() {
		if e.Class.Exempt() {
			rows = append(rows, k)
		}
	}
	reached := 0
	for _, row := range rows {
		method, pattern, _ := strings.Cut(row, " ")
		p := concretePath(pattern)
		last := strings.LastIndexByte(p, '/')
		encoded := p[:last+1] + "%" + strings.ToUpper(hexByte(p[last+1])) + p[last+2:]
		for _, v := range []struct{ name, method, path string }{
			{"as registered", method, p},
			{"query string", method, p + "?via=admission-test"},
			{"trailing slash", method, p + "/"},
			{"upper case", method, strings.ToUpper(p)},
			{"mixed case tail", method, p[:last+1] + strings.ToUpper(p[last+1:])},
			{"percent-encoded", method, encoded},
			{"doubled slash", method, strings.Replace(p, "/api/v1/", "/api/v1//", 1)},
			{"dot segment", method, strings.Replace(p, "/api/v1/", "/api/v1/./", 1)},
			{"HEAD", http.MethodHead, p},
			{"OPTIONS", http.MethodOptions, p},
		} {
			wOff := admissionDo(off, v.method, v.path, auth, bodyFor(v.method))
			wSat := admissionDo(sat, v.method, v.path, auth, bodyFor(v.method))
			t.Logf("%-45s %-16s off=%d saturated=%d", row, v.name, wOff.Code, wSat.Code)
			if v.name == "as registered" || v.name == "query string" {
				require.False(t, routerMiss(wOff.Code, wOff.Body.String()), "%s %s: premise: the router must reach the handler", row, v.name)
			}
			if routerMiss(wOff.Code, wOff.Body.String()) {
				continue
			}
			reached++
			require.NotEqual(t, http.StatusServiceUnavailable, wSat.Code, "%s (%s %s %s) reaches the handler and must never be refused: %s", row, v.name, v.method, v.path, wSat.Body.String())
			require.Equal(t, wOff.Code, wSat.Code, "%s (%s %s %s): the saturated router answered differently", row, v.name, v.method, v.path)
		}
	}
	require.GreaterOrEqual(t, reached, 2*len(rows))
}

func hexByte(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&0xf]})
}
