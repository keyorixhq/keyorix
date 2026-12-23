package rotation

// azure_orphan_test.go: issue #5919, item 1. Graph adds the secret but the addPassword reply
// never arrives whole (connection reset, truncated body, 5xx, caller cancelled, no secret
// text). The executor must then remove the secret this attempt added, found by the
// per-attempt nonce in its displayName, and nothing else: not a prior secret, not a secret a
// concurrent rotation of the same app added, not one an operator added.
//
// The fake Graph is a stateful httptest server behind the executor's real azureGraphClient
// (request encoding, reply decoding, status handling); only the host is retargeted. What it
// does NOT verify: Graph's own eventual consistency (a just-added secret missing from an
// immediate listing is modelled only by the "not listed" error text, not by a test).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	orphanApp    = "00000000-0000-4000-8000-0000000000b1"
	orphanSecret = "orphan-secret-text-never-delivered"
	orphanPeer   = "keyorix-rotated-00000000feedface" // a concurrent attempt's secret
)

type orphanCred struct{ KeyID, DisplayName string }

// orphanGraph is the stateful fake. addMode says how the addPassword reply is delivered
// AFTER the secret was added; listFailAfterAdd and removeStatus inject the cleanup faults.
type orphanGraph struct {
	mu               sync.Mutex
	creds            []orphanCred
	n                int
	addMode          string // "reset", "truncated", "504", "no-secret", "400", "ok"
	onAdd            func(*orphanGraph)
	listFailAfterAdd bool
	removeStatus     int
	added            bool
	addNames         []string
	log              []string
}

func (g *orphanGraph) names() []string {
	out := make([]string, 0, len(g.creds))
	for _, c := range g.creds {
		out = append(out, c.DisplayName)
	}
	return out
}

func (g *orphanGraph) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodGet:
		g.log = append(g.log, "list")
		if g.listFailAfterAdd && g.added {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"passwordCredentials": toGraph(g.creds)})
	case strings.HasSuffix(r.URL.Path, "/addPassword"):
		g.log = append(g.log, "add")
		var req struct {
			PasswordCredential struct {
				DisplayName string `json:"displayName"`
			} `json:"passwordCredential"`
		}
		_ = json.Unmarshal(body, &req)
		g.addNames = append(g.addNames, req.PasswordCredential.DisplayName)
		if g.addMode == "400" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		g.n++
		id := fmt.Sprintf("33333333-0000-4000-8000-%012d", g.n)
		g.creds = append(g.creds, orphanCred{KeyID: id, DisplayName: req.PasswordCredential.DisplayName})
		g.added = true
		if g.onAdd != nil {
			g.onAdd(g)
		}
		reply := fmt.Sprintf(`{"keyId":%q,"secretText":%q,"displayName":%q}`, id, orphanSecret, req.PasswordCredential.DisplayName)
		switch g.addMode {
		case "reset":
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
		case "truncated":
			conn, buf, _ := w.(http.Hijacker).Hijack()
			_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(reply), reply[:12])
			_ = buf.Flush()
			_ = conn.Close()
		case "504":
			w.WriteHeader(http.StatusGatewayTimeout)
		case "no-secret":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"keyId":%q}`, id)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, reply)
		}
	case strings.HasSuffix(r.URL.Path, "/removePassword"):
		var req struct {
			KeyID string `json:"keyId"`
		}
		_ = json.Unmarshal(body, &req)
		g.log = append(g.log, "remove:"+req.KeyID)
		if g.removeStatus != 0 {
			w.WriteHeader(g.removeStatus)
			return
		}
		kept := g.creds[:0]
		for _, c := range g.creds {
			if c.KeyID != req.KeyID {
				kept = append(kept, c)
			}
		}
		g.creds = kept
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func toGraph(cs []orphanCred) []map[string]string {
	out := make([]map[string]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, map[string]string{"keyId": c.KeyID, "displayName": c.DisplayName})
	}
	return out
}

// runOrphan rotates orphanApp against g through the real Graph client and returns the values
// handed to commit and the error.
func runOrphan(ctx context.Context, t *testing.T, g *orphanGraph) ([]string, error) {
	t.Helper()
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	e := NewAzureAppSecretExecutor("azure-orphan", []string{"00000000-"})
	e.newClient = func(context.Context) (azureGraphAPI, error) {
		return &azureGraphClient{tokenSource: hostileTokenSource{}, http: &http.Client{
			Timeout: azureHTTPTimeout, CheckRedirect: refuseAzureGraphRedirect,
			Transport: retarget{to: u, base: &http.Transport{}},
		}}, nil
	}
	var stored []string
	err := containExecutor(e).(CommitAwareGenerator).GenerateUpstreamCommit(ctx, orphanApp, func(v string) error {
		stored = append(stored, v)
		return nil
	})
	return stored, err
}

func orphanPriors() []orphanCred {
	return []orphanCred{
		{KeyID: "11111111-0000-4000-8000-000000000001", DisplayName: "keyorix-rotated"},
		{KeyID: "11111111-0000-4000-8000-000000000002", DisplayName: "ci-deploy"},
	}
}

// assertOrphanErr checks what every unreadable-reply error must hold: it is an error, it
// repeats neither the secret text nor the bearer token, and nothing was committed.
func assertOrphanErr(t *testing.T, err error, stored []string) {
	t.Helper()
	require.Error(t, err)
	assert.NotContains(t, err.Error(), orphanSecret)
	assert.NotContains(t, err.Error(), hostileGraphBearer)
	assert.Empty(t, stored, "nothing may be committed after an unreadable addPassword reply")
}

// The red test of #5919: Graph adds the secret and the reply is lost in one of the ways an
// HTTP exchange can be lost; the secret this attempt added must be gone afterwards, the priors kept.
func TestAzureUnreadableAddReply_RemovesOnlyThisAttemptsSecret(t *testing.T) {
	for _, mode := range []string{"reset", "truncated", "504", "no-secret"} {
		t.Run(mode, func(t *testing.T) {
			g := &orphanGraph{creds: orphanPriors(), addMode: mode}
			stored, err := runOrphan(context.Background(), t, g)
			assertOrphanErr(t, err, stored)
			assert.Equal(t, []string{"keyorix-rotated", "ci-deploy"}, g.names(), "only the secret added by this attempt may be removed")
			assert.Contains(t, err.Error(), "was removed and the prior secrets were kept")
		})
	}
}

// Two rotations of the same app at once (another replica, or a second backend whose
// allowed_refs reach the app): while this attempt's reply is lost, the other attempt adds its
// own secret. Only this attempt's secret is removed; the other attempt's key survives.
func TestAzureUnreadableAddReply_ConcurrentRotationKeySurvives(t *testing.T) {
	g := &orphanGraph{creds: orphanPriors(), addMode: "reset", onAdd: func(g *orphanGraph) {
		g.creds = append(g.creds, orphanCred{KeyID: "44444444-0000-4000-8000-000000000004", DisplayName: orphanPeer})
	}}
	stored, err := runOrphan(context.Background(), t, g)
	assertOrphanErr(t, err, stored)
	assert.Equal(t, []string{"keyorix-rotated", "ci-deploy", orphanPeer}, g.names())
	assert.NotContains(t, g.log, "remove:44444444-0000-4000-8000-000000000004")
}

// The caller's context is cancelled while the add is in flight: the lookup and the removal run
// on a context that survives the cancellation.
func TestAzureUnreadableAddReply_CallerCancelled_StillRemoves(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := &orphanGraph{creds: orphanPriors(), addMode: "reset", onAdd: func(*orphanGraph) { cancel() }}
	stored, err := runOrphan(ctx, t, g)
	assertOrphanErr(t, err, stored)
	assert.Equal(t, []string{"keyorix-rotated", "ci-deploy"}, g.names())
}

// The lookup fails: nothing is removed and the error names the secret to delete by its
// displayName (this attempt's nonce), so the operator can find it.
func TestAzureUnreadableAddReply_LookupFails_NamesSecret(t *testing.T) {
	g := &orphanGraph{creds: orphanPriors(), addMode: "reset", listFailAfterAdd: true}
	stored, err := runOrphan(context.Background(), t, g)
	assertOrphanErr(t, err, stored)
	require.Len(t, g.addNames, 1)
	assert.Contains(t, err.Error(), g.addNames[0])
	assert.Contains(t, err.Error(), "live but unrecorded")
	assert.Len(t, g.creds, 3, "nothing may be removed when the lookup failed")
	for _, l := range g.log {
		assert.False(t, strings.HasPrefix(l, "remove:"), "unexpected %s", l)
	}
}

// The removal is refused: the error names the keyId and says the secret is live.
func TestAzureUnreadableAddReply_RemoveFails_NamesKeyID(t *testing.T) {
	g := &orphanGraph{creds: orphanPriors(), addMode: "reset", removeStatus: http.StatusForbidden}
	stored, err := runOrphan(context.Background(), t, g)
	assertOrphanErr(t, err, stored)
	assert.Contains(t, err.Error(), "33333333-0000-4000-8000-000000000001")
	assert.Contains(t, err.Error(), "could not be removed")
	assert.Equal(t, []string{"list", "add", "list", "remove:33333333-0000-4000-8000-000000000001"}, g.log)
}

// A 4xx is Graph refusing the add (at its cap Graph answers 400): nothing was added, so no
// lookup runs and nothing is removed.
func TestAzureAddRefused_NoLookupNoRemove(t *testing.T) {
	g := &orphanGraph{creds: orphanPriors(), addMode: "400"}
	stored, err := runOrphan(context.Background(), t, g)
	assertOrphanErr(t, err, stored)
	assert.Equal(t, []string{"list", "add"}, g.log)
	assert.Len(t, g.creds, 2)
}

// Every attempt names its secret with a fresh nonce, and a successful rotation is unchanged:
// the new secret is committed, the priors removed, the new secret kept.
func TestAzureAddPassword_PerAttemptDisplayName(t *testing.T) {
	g := &orphanGraph{creds: orphanPriors(), addMode: "ok"}
	stored, err := runOrphan(context.Background(), t, g)
	require.NoError(t, err)
	assert.Equal(t, []string{orphanSecret}, stored)
	_, err = runOrphan(context.Background(), t, g)
	require.NoError(t, err)
	require.Len(t, g.addNames, 2)
	for _, n := range g.addNames {
		assert.Regexp(t, `^keyorix-rotated-[0-9a-f]{16}$`, n)
	}
	assert.NotEqual(t, g.addNames[0], g.addNames[1])
	assert.Equal(t, g.addNames[1:], g.names())
}
