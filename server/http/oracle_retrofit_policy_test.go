// oracle_retrofit_policy_test.go: two access-policy oracles applied to every project-scoped
// GET route the real router registers (generated steps, not mutated input).
//
//   - identity swap: a call that succeeds for the admin on project A is repeated, with the
//     same setup, as a principal that holds nothing and as a principal whose only grants
//     are in project B. Both repeats must be denials.
//   - existence leakage: for the same two callers, the answer for the existing project A
//     must match the answer for a project id that does not exist (status, body shape,
//     response header names), as docs/adr-096-anti-enumeration-403-for-both.md requires
//     for callers without the global permission. Timing is compared coarsely and only
//     reported unless KX_RETROFIT_TIMING=1.
//
// Switches: KX_RETROFIT_ORACLES may list identity-swap and/or existence-leak (default
// both). Rows the ADR leaves open are listed by the oracle as questions, not failures.
package http

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/resporacle"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/retrofit"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
)

// policyAllow lists routes whose behaviour an ADR or spec row says is intended. Every row
// names its citation; an empty map is the expected state until a row is justified.
var policyAllow = map[string]string{
	// "GET /api/v1/projects/{id}/x": "docs/adr-NNN-....md: why",
}

var policyParam = regexp.MustCompile(`\{[^}]+\}`)

type policyWorld struct {
	router             http.Handler
	adminTok           string
	lowTok, foreignTok string
	projA              uint
	respHits           []string // resporacle findings of the replay; classes, locations and digests only
}

func newPolicyWorld(t *testing.T) *policyWorld {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	c := newTestCore(t)
	router, err := NewRouter(&config.Config{}, c)
	require.NoError(t, err)
	ctx := context.Background()
	adminTok := createTestToken(t, c)
	projects, err := c.Storage().ListProjects(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, projects)
	admin, err := c.GetUserByEmail(ctx, "testadmin@example.com")
	require.NoError(t, err)
	projB, err := c.CreateProject(ctx, "policyB", "foreign tenant")
	require.NoError(t, err)

	perms, err := c.ListPermissions(ctx)
	require.NoError(t, err)
	role, err := c.Storage().CreateRole(ctx, mustFolded(t, "policy-foreign-role"), "grants only in B")
	require.NoError(t, err)
	for _, p := range perms {
		if p.Name == "secrets.read" || p.Name == "secrets.write" {
			require.NoError(t, c.AssignPermissionToRole(ctx, admin.ID, role.ID, p.ID, false))
		}
	}
	mk := func(name string, withRole bool) string {
		u, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: name, Email: name + "@example.com", Password: "Xk9#mQ7zLp2!vR4t"})
		require.NoError(t, err)
		if withRole {
			require.NoError(t, c.Storage().AssignRole(ctx, u.ID, role.ID, core.Scope{ProjectID: projB.ID}))
		}
		s, _, err := c.Login(ctx, &core.LoginRequest{Username: name, Password: "Xk9#mQ7zLp2!vR4t"})
		require.NoError(t, err)
		return s.SessionToken
	}
	return &policyWorld{router: router, adminTok: adminTok, lowTok: mk("policylow", false), foreignTok: mk("policyforeign", true), projA: projects[0].ID}
}

func mustFolded(t *testing.T, s string) identity.FoldedName {
	t.Helper()
	n, err := identity.NewFoldedName(s)
	require.NoError(t, err)
	return n
}

func (w *policyWorld) do(tok, path string) retrofit.Exchange {
	srv := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	start := time.Now()
	w.router.ServeHTTP(srv, req)
	res := srv.Result()
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	if m := respOracleMode(); m != "" && m != "0" { // KX_RESPONSE_ORACLE, default off: passive checks on the replayed answer
		res.Body = io.NopCloser(bytes.NewReader(body))
		for _, f := range resporacle.Check(req, res) {
			w.respHits = append(w.respHits, f.Class+"\t"+f.Severity+"\tGET "+path+"\t"+f.Where+"\t"+f.Digest)
		}
	}
	ex := retrofit.Exchange{Status: res.StatusCode, Body: body, Dur: time.Since(start)}
	for k := range res.Header {
		ex.HeaderKeys = append(ex.HeaderKeys, k)
	}
	return ex
}

// projectGETRoutes returns the registered GET patterns whose only path parameter is the
// project id (the object address this oracle swaps).
func projectGETRoutes(t *testing.T, router http.Handler) []string {
	t.Helper()
	routes, ok := router.(chi.Routes)
	require.True(t, ok, "NewRouter must return a chi router so its routes can be walked")
	var out []string
	require.NoError(t, chi.Walk(routes, func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method != http.MethodGet || !strings.Contains(pattern, "/projects/{id}") || strings.Contains(pattern, "*") {
			return nil
		}
		if len(policyParam.FindAllString(pattern, -1)) == 1 {
			out = append(out, pattern)
		}
		return nil
	}))
	sort.Strings(out)
	return out
}

func TestOracleRetrofitPolicyOracles(t *testing.T) {
	enabled := os.Getenv("KX_RETROFIT_ORACLES")
	doSwap, doLeak := retrofit.Enabled(enabled, "identity-swap"), retrofit.Enabled(enabled, "existence-leak")
	if !doSwap && !doLeak {
		t.Skip("neither policy oracle is switched on in KX_RETROFIT_ORACLES")
	}
	w := newPolicyWorld(t)
	const absentID = "999999"
	var steps, swaps, swapBad, leakPairs, leakBad int
	var questions []string
	for _, pattern := range projectGETRoutes(t, w.router) {
		pathA := policyParam.ReplaceAllString(pattern, strconv.FormatUint(uint64(w.projA), 10))
		pathAbsent := policyParam.ReplaceAllString(pattern, absentID)
		ref := "GET " + pattern
		if orig := w.do(w.adminTok, pathA); orig.Status < 200 || orig.Status > 299 {
			continue // the step does not succeed for A: nothing to swap
		}
		steps++
		if _, ok := policyAllow[ref]; ok {
			continue
		}
		for who, tok := range map[string]string{"no-grants": w.lowTok, "other-project": w.foreignTok} {
			hidden := w.do(tok, pathA)
			if doSwap {
				swaps++
				if ok, why := retrofit.SwapVerdict(hidden); !ok {
					swapBad++
					t.Errorf("identity-swap %s as %s: %s", ref, who, why)
				}
			}
			if doLeak {
				leakPairs++
				absent := w.do(tok, pathAbsent)
				if ok, why := retrofit.LeakVerdict(hidden, absent); !ok {
					if hidden.Status == 403 || absent.Status == 403 {
						leakBad++
						t.Errorf("existence-leak %s as %s: %s (ADR-096 convention A requires one answer)", ref, who, why)
					} else {
						questions = append(questions, ref+" as "+who+": "+why)
					}
				}
			}
		}
	}
	require.NotZero(t, steps, "no project-scoped GET route succeeded for the admin: the generated steps are empty")
	for _, q := range questions {
		t.Logf("QUESTION (ADR-096 does not cover a non-403 pair): %s", q)
	}
	for _, h := range w.respHits {
		t.Logf("RESPONSE-ORACLE %s", h)
	}
	t.Logf("policy oracles: steps=%d identity-swap calls=%d failures=%d; existence-leak pairs=%d failures=%d questions=%d",
		steps, swaps, swapBad, leakPairs, leakBad, len(questions))
}
