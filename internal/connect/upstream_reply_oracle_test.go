package connect

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// Upstream-response oracle targets (docs/fuzzing/failopen-oracle.md,
// "Upstream replies"). Each target serves one valid reply per route from a
// fake peer, mutates one route at a time (hostile.ReplyMutations), and
// requires the connector to refuse the reply or return exactly the pristine
// result, and to return the pristine result again on the next pristine call
// made on the same instance (no cached partial state).

// replyTarget is one route of one connector call under the oracle.
type replyTarget struct {
	name        string
	valid       string
	errBody     string
	errStatuses []int
	// byDesign: mutations a documented reading turns into another result.
	byDesign map[string]string
	// call runs the connector once with m applied to the route (nil:
	// pristine), then once pristine, on one instance.
	call func(t *testing.T, m *hostile.ReplyMutation) hostile.ReplyOutcome
}

// upstreamReplyKnownOpen: "<target>|<mutation>" -> tracking id, for results
// of the survey on main that stay open (registered by
// registerUpstreamReplyKnownOpen from init()).
var upstreamReplyKnownOpen = map[string]map[string]string{}

//nolint:unused // registration hook; the survey on main left no connect row open
func registerUpstreamReplyKnownOpen(target, mutation, id string) {
	if upstreamReplyKnownOpen[target] == nil {
		upstreamReplyKnownOpen[target] = map[string]string{}
	}
	upstreamReplyKnownOpen[target][mutation] = id
}

var upstreamReplyTargets []replyTarget

func registerReplyTarget(rt replyTarget) { upstreamReplyTargets = append(upstreamReplyTargets, rt) }

func TestUpstreamReplyOracle(t *testing.T) {
	if len(upstreamReplyTargets) < 3 {
		t.Fatalf("only %d upstream-reply targets registered", len(upstreamReplyTargets))
	}
	for _, rt := range upstreamReplyTargets {
		t.Run(rt.name, func(t *testing.T) {
			runReplyTarget(t, rt, upstreamReplyKnownOpen[rt.name])
		})
	}
}

func runReplyTarget(t *testing.T, rt replyTarget, known map[string]string) {
	t.Helper()
	statuses := rt.errStatuses
	if statuses == nil {
		statuses = []int{http.StatusFound, http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError}
	}
	problems, err := hostile.RunReplyOracle([]byte(rt.valid), []byte(rt.errBody), statuses, rt.byDesign,
		func(m *hostile.ReplyMutation) hostile.ReplyOutcome { return rt.call(t, m) })
	if err != nil {
		t.Fatal(err)
	}
	if p, bad := problems["pristine"]; bad {
		t.Fatalf("pristine control: %s", p)
	}
	open, hits, closed := hostile.SplitReplyProblems(problems, known)
	for _, h := range hits {
		t.Log(h)
	}
	for _, c := range closed {
		guardrules.KnownFindingClosed(t, c, rt.name)
	}
	for _, o := range open {
		t.Error(o)
	}
}

// replyServer answers each request with the route's body; route(r) picks the
// route name, and while *cur is set the route named mutated answers with it.
func replyServer(t *testing.T, bodies map[string]string, route func(*http.Request) string, mutated string, cur *atomic.Pointer[hostile.ReplyMutation]) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := route(r)
		status, body := http.StatusOK, []byte(bodies[name])
		if m := cur.Load(); m != nil && name == mutated {
			body = m.Body
			if m.Status != 0 {
				status = m.Status
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const (
	vaultReplySecretV2 = `{"request_id":"r1","lease_duration":0,"renewable":false,"data":{"data":{"password":"p"},"metadata":{"version":2,"destroyed":false}}}`
	vaultReplyErr      = `{"errors":["permission denied"]}`
	vaultReplyLookup   = `{"data":{"ttl":3600,"renewable":true,"policies":["default"]}}`
)

// vaultGetSecretTarget mutates one of the two routes GetSecret reads.
func vaultGetSecretTarget(route, valid string, byDesign map[string]string) replyTarget {
	return replyTarget{
		name: "vault.GetSecret/" + route, valid: valid, errBody: vaultReplyErr, byDesign: byDesign,
		call: func(t *testing.T, m *hostile.ReplyMutation) hostile.ReplyOutcome {
			var cur atomic.Pointer[hostile.ReplyMutation]
			cur.Store(m)
			srv := replyServer(t, map[string]string{"mount-info": vaultMountInfoV2(), "secret": vaultReplySecretV2},
				func(r *http.Request) string {
					if strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/") {
						return "mount-info"
					}
					return "secret"
				}, route, &cur)
			c := NewVaultConnector("v", srv.URL, "tok", nil)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var o hostile.ReplyOutcome
			o.Got, o.Err = c.GetSecret(ctx, "secret/data/myapp")
			cur.Store(nil)
			o.After, o.AfterErr = c.GetSecret(ctx, "secret/data/myapp")
			return o
		},
	}
}

// vaultPayload: the KV payload is arbitrary JSON the operator stored, so a
// mutation inside it is a different secret, not a misread reply.
var vaultPayload = map[string]string{
	"$.data.data.password null":       "KV payload is opaque JSON",
	"$.data.data.password wrong-type": "KV payload is opaque JSON",
	"$.data.data.password empty":      "KV payload is opaque JSON",
	"$.data.data.password enum":       "KV payload is opaque JSON",
	"$.data.data.password dup-null":   "KV payload is opaque JSON; duplicate names have no single reading (hostile RULES.md amendment 2)",
}

// vaultMountV1: Vault's own KV preflight reads a mount with no options, null
// or empty options, or an empty version as KV v1
// (TestVault_MountInfoOptionsNullIsKVv1); a v2 body read as v1 is a different
// result by design.
var vaultMountV1 = map[string]string{
	"$.data.options delete":         "absent options = KV v1 (Vault KV preflight)",
	"$.data.options null":           "null options = KV v1 (Vault KV preflight)",
	"$.data.options empty":          "empty options = KV v1 (Vault KV preflight)",
	"$.data.options.version delete": "absent version = KV v1 (Vault KV preflight)",
	"$.data.options.version empty":  "empty version = KV v1 (Vault KV preflight)",
	"$.data.options dup-null":       "duplicate names have no single reading (hostile RULES.md amendment 2); the last, null, reads as KV v1",
}

// vaultLookupReadings: lookup-self readings that change the result by design.
var vaultLookupReadings = map[string]string{
	"$.data.ttl zero":         "explicit ttl 0 is a root token (TestVault_CheckTokenTTL_ExplicitZeroIsRootToken)",
	"$.data.renewable delete": "absent renewable reads as false: no renewal is attempted (the conservative reading)",
	"$.data.renewable null":   "null renewable reads as false: no renewal is attempted (the conservative reading)",
}

func init() {
	registerReplyTarget(vaultGetSecretTarget("mount-info", vaultMountInfoV2(), vaultMountV1))
	registerReplyTarget(vaultGetSecretTarget("secret", vaultReplySecretV2, vaultPayload))
	registerReplyTarget(replyTarget{
		name: "vault.CheckTokenTTL", valid: vaultReplyLookup, errBody: vaultReplyErr,
		byDesign: vaultLookupReadings,
		call: func(t *testing.T, m *hostile.ReplyMutation) hostile.ReplyOutcome {
			var cur atomic.Pointer[hostile.ReplyMutation]
			cur.Store(m)
			srv := replyServer(t, map[string]string{"lookup": vaultReplyLookup}, func(*http.Request) string { return "lookup" }, "lookup", &cur)
			c := NewVaultConnector("v", srv.URL, "tok", nil)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			render := func(ttl int, renewable bool, err error) (string, error) {
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("ttl=%d renewable=%t", ttl, renewable), nil
			}
			var o hostile.ReplyOutcome
			o.Got, o.Err = render(c.CheckTokenTTL(ctx))
			cur.Store(nil)
			o.After, o.AfterErr = render(c.CheckTokenTTL(ctx))
			return o
		},
	})
}
