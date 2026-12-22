package dynamic

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// Upstream-response oracle targets for the Kubernetes engine
// (docs/fuzzing/failopen-oracle.md, "Upstream replies"). Issue with
// revocable:true reads two replies: the bound Secret creation and the
// TokenRequest. One route is mutated at a time; Issue must refuse the reply
// or return the pristine credential, a pristine Issue right after must still
// work, and a refused Issue must leave no bound Secret behind on the peer.

const (
	k8sReplySecret = `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"n","namespace":"ns","uid":"0f6e1c1e-0000-4000-8000-000000000001"},"type":"Opaque"}`
	k8sReplyToken  = `{"kind":"TokenRequest","apiVersion":"authentication.k8s.io/v1","spec":{"audiences":["https://kubernetes.default.svc"],"expirationSeconds":3600},"status":{"token":"tok","expirationTimestamp":"2099-01-01T00:00:00Z"}}`
	k8sReplyErr    = `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"denied","reason":"Forbidden","code":403}`
)

// k8sReplyKnownOpen: "<target>|<mutation>" rows from the survey on main that
// stay open, as route -> mutation -> tracking id.
var k8sReplyKnownOpen = map[string]map[string]string{}

func registerK8sReplyKnownOpen(target, mutation, id string) { //nolint:unused // registration hook; empty since #5790 closed the bound-secret rows, the next row is a new file
	if k8sReplyKnownOpen[target] == nil {
		k8sReplyKnownOpen[target] = map[string]string{}
	}
	k8sReplyKnownOpen[target][mutation] = id
}

// k8sReplyPeer is a fake API server: it tracks which bound Secrets exist
// (created on a 2xx answer to POST .../secrets, gone on DELETE).
type k8sReplyPeer struct {
	mu      sync.Mutex
	mutated string
	m       *hostile.ReplyMutation
	live    map[string]bool // bound Secret name -> exists
}

func (p *k8sReplyPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	route, body := "token", k8sReplyToken
	switch {
	case r.Method == http.MethodDelete:
		delete(p.live, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		w.WriteHeader(http.StatusOK)
		return
	case strings.HasSuffix(r.URL.Path, "/secrets"):
		route, body = "bound-secret", k8sReplySecret
	}
	status := http.StatusCreated
	if p.m != nil && route == p.mutated {
		body = string(p.m.Body)
		if p.m.Status != 0 {
			status = p.m.Status
		}
	}
	if route == "bound-secret" && status/100 == 2 {
		var req struct {
			Metadata struct{ Name string } `json:"metadata"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		p.live[req.Metadata.Name] = true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func k8sReplyCall(t *testing.T, route string, m *hostile.ReplyMutation) hostile.ReplyOutcome {
	p := &k8sReplyPeer{mutated: route, m: m, live: map[string]bool{}}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	e := &KubernetesEngine{minter: &realK8sMinter{host: srv.URL, token: "t",
		hc: &http.Client{Timeout: 5 * time.Second, CheckRedirect: refuseRedirect}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	render := func(cred Credential, _ string, err error) (string, error) {
		if err != nil {
			return "", err
		}
		var b strings.Builder
		for _, k := range slices.Sorted(maps.Keys(cred.Fields)) {
			fmt.Fprintf(&b, "%s=%s;", k, cred.Fields[k])
		}
		return b.String(), nil
	}
	var o hostile.ReplyOutcome
	o.Got, o.Err = render(e.Issue(ctx, k8sStubDSN, "", time.Hour))
	p.mu.Lock()
	if o.Err != nil && len(p.live) > 0 {
		o.Residue = fmt.Sprintf("%d bound Secret(s) left after a refused Issue", len(p.live))
	}
	p.m = nil
	p.mu.Unlock()
	o.After, o.AfterErr = render(e.Issue(ctx, k8sStubDSN, "", time.Hour))
	return o
}

func TestUpstreamReplyOracle_Kubernetes(t *testing.T) {
	for _, rt := range []struct {
		route, valid string
		byDesign     map[string]string
	}{
		{"bound-secret", k8sReplySecret, map[string]string{
			"$.metadata.uid enum": "the uid is an opaque server-assigned id",
		}},
		{"token", k8sReplyToken, map[string]string{
			"$.status.token enum": "the token is opaque payload",
		}},
	} {
		name := "k8s.Issue/" + rt.route
		t.Run(name, func(t *testing.T) {
			problems, err := hostile.RunReplyOracle([]byte(rt.valid), []byte(k8sReplyErr),
				[]int{http.StatusFound, http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError},
				rt.byDesign, func(m *hostile.ReplyMutation) hostile.ReplyOutcome { return k8sReplyCall(t, rt.route, m) })
			if err != nil {
				t.Fatal(err)
			}
			if p, bad := problems["pristine"]; bad {
				t.Fatalf("pristine control: %s", p)
			}
			open, hits, closed := hostile.SplitReplyProblems(problems, k8sReplyKnownOpen[name])
			for _, h := range hits {
				t.Log(h)
			}
			for _, c := range closed {
				guardrules.KnownFindingClosed(t, c, name)
			}
			for _, o := range open {
				t.Error(o)
			}
		})
	}
}
