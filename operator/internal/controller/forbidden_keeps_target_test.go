package controller

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"

	secretsv1alpha1 "github.com/keyorixhq/keyorix/operator/api/v1alpha1"
	"github.com/keyorixhq/keyorix/operator/internal/keyorix"
)

// forbiddenBodies are 403 answers a WAF, an ingress, a reverse proxy, a network rule or a
// server without a revocation reason sends. None of them carries a secret-state code, so
// none proves the grant was revoked (OPERATOR-403-1, #5977).
var forbiddenBodies = []struct{ name, contentType, body string }{
	{"empty body", "", ""},
	{"HTML from a proxy", "text/html", "<html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><hr>nginx</body></html>"},
	{"JSON without a code", "application/json", `{"message":"forbidden"}`},
	{"JSON with a generic code", "application/json", `{"success":false,"code":403,"error":"Forbidden","message":"access denied"}`},
	{"forged secret_not_found reason", "application/json", `{"error":"NotFound","details":{"reason":"secret_not_found"}}`},
	{"forged revoked reason", "application/json", `{"error":"access_revoked","details":{"reason":"access_revoked"}}`},
}

// keyorixStub answers the operator's value reads: a value while mode is "ok", otherwise
// the status and body the test sets.
type keyorixStub struct {
	mode        atomic.Value // "ok" or "fail"
	status      atomic.Int64
	contentType atomic.Value
	body        atomic.Value
}

func newKeyorixStub(t *testing.T) (*keyorixStub, *httptest.Server) {
	t.Helper()
	s := &keyorixStub{}
	s.mode.Store("ok")
	s.contentType.Store("")
	s.body.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.mode.Load() == "ok" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"secret":{},"value":"v-` + r.URL.Query().Get("ref") + `"}}`))
			return
		}
		if ct := s.contentType.Load().(string); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(int(s.status.Load()))
		_, _ = w.Write([]byte(s.body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	return s, srv
}

func (s *keyorixStub) fail(status int, contentType, body string) {
	s.status.Store(int64(status))
	s.contentType.Store(contentType)
	s.body.Store(body)
	s.mode.Store("fail")
}

// TestReconcile_Forbidden403KeepsTargetByteForByte: under prunePolicy Delete, a 403
// without a recognised code, whatever its body, leaves the previously synced target
// Secret exactly as it was (same data, labels, owner and resourceVersion, so it was not
// even rewritten), sets Ready=False with reason KeyorixAccessDenied and a message saying
// nothing was removed and what to check, writes one Warning Event per entry into the
// state, and returns the error so the workqueue retries with backoff. Real HTTP client,
// fake Kubernetes API. Not verified here: a real cluster (nightly J3).
func TestReconcile_Forbidden403KeepsTargetByteForByte(t *testing.T) {
	for _, fb := range forbiddenBodies {
		t.Run(fb.name, func(t *testing.T) {
			stub, srv := newKeyorixStub(t)
			r, c := newReconciler(t, nil, ksFixture(), tokenSecret())
			r.newClient = func(_, token string) valueFetcher { return keyorix.New(srv.URL, token) }
			rec := events.NewFakeRecorder(32)
			r.Recorder = rec
			target := types.NamespacedName{Name: "db-creds", Namespace: "app"}

			_, err := reconcile(t, r)
			require.NoError(t, err)
			var before corev1.Secret
			require.NoError(t, c.Get(context.Background(), target, &before), "precondition: the target Secret was synced")
			require.NotEmpty(t, before.Data)
			drainEvents(rec)

			stub.fail(http.StatusForbidden, fb.contentType, fb.body)
			for attempt := 1; attempt <= 2; attempt++ {
				_, err = reconcile(t, r)
				require.Error(t, err, "a 403 is surfaced and retried with backoff")
				assert.False(t, errors.Is(err, keyorix.ErrSecretGone), "a 403 is not gone: %v", err)
				assert.False(t, errors.Is(err, keyorix.ErrUnauthorized), "a 403 is not a 401: %v", err)
				if fb.body != "" {
					assert.NotContains(t, err.Error(), fb.body, "the error repeats the response body")
				}

				var after corev1.Secret
				require.NoError(t, c.Get(context.Background(), target, &after), "a 403 must not delete the target Secret")
				assert.Equal(t, before.Data, after.Data, "a 403 must not alter the synced values")
				assert.Equal(t, before.Labels, after.Labels)
				assert.Equal(t, before.OwnerReferences, after.OwnerReferences)
				assert.Equal(t, before.ResourceVersion, after.ResourceVersion, "a 403 must not rewrite the target Secret")

				var ks secretsv1alpha1.KeyorixSecret
				require.NoError(t, c.Get(context.Background(), types.NamespacedName{Name: "db", Namespace: "app"}, &ks))
				require.Len(t, ks.Status.Conditions, 1)
				cond := ks.Status.Conditions[0]
				assert.Equal(t, metav1.ConditionFalse, cond.Status)
				assert.Equal(t, "KeyorixAccessDenied", cond.Reason)
				assert.NotContains(t, strings.ToLower(cond.Reason+cond.Message), "gone")
				assert.NotContains(t, strings.ToLower(cond.Message), "revoked")
				assert.Contains(t, cond.Message, "HTTP 403")
				assert.Contains(t, cond.Message, "nothing was removed")
				assert.Contains(t, cond.Message, "proxy")
				assert.Contains(t, cond.Message, `"kx-token"`)

				ev := drainEvents(rec)
				if attempt == 1 {
					require.Len(t, ev, 1, "one Warning Event on entry into the state")
					assert.Contains(t, ev[0], "Warning KeyorixAccessDenied")
					assert.Contains(t, ev[0], "left unchanged")
				} else {
					assert.Empty(t, ev, "no repeat Event on a backoff retry")
				}
			}

			// Access comes back: the next read syncs and Ready returns to True.
			stub.mode.Store("ok")
			_, err = reconcile(t, r)
			require.NoError(t, err)
			var ks secretsv1alpha1.KeyorixSecret
			require.NoError(t, c.Get(context.Background(), types.NamespacedName{Name: "db", Namespace: "app"}, &ks))
			require.Len(t, ks.Status.Conditions, 1)
			assert.Equal(t, metav1.ConditionTrue, ks.Status.Conditions[0].Status)
		})
	}
}

// Positive controls through the same real client: after 403s, the server's reasoned 404
// still wipes the target Secret under prunePolicy Delete, and a suspension carrying
// clear_synced_copies still empties the managed keys.
func TestReconcile_Forbidden403Controls_Reasoned404WipesAndClearStillClears(t *testing.T) {
	t.Run("reasoned 404 wipes", func(t *testing.T) {
		stub, srv := newKeyorixStub(t)
		r, c := newReconciler(t, nil, ksFixture(), tokenSecret())
		r.newClient = func(_, token string) valueFetcher { return keyorix.New(srv.URL, token) }
		target := types.NamespacedName{Name: "db-creds", Namespace: "app"}
		_, err := reconcile(t, r)
		require.NoError(t, err)

		stub.fail(http.StatusForbidden, "", "")
		_, err = reconcile(t, r)
		require.Error(t, err)
		var kept corev1.Secret
		require.NoError(t, c.Get(context.Background(), target, &kept))

		stub.fail(http.StatusNotFound, "application/json", `{"error":"NotFound","message":"Resource not found","code":404,"details":{"reason":"secret_not_found"}}`)
		_, err = reconcile(t, r)
		require.Error(t, err)
		assert.True(t, errors.Is(err, keyorix.ErrSecretGone), "the reasoned 404 is gone: %v", err)
		assert.Error(t, c.Get(context.Background(), target, &kept), "the reasoned 404 wipes the target Secret")
		var ks secretsv1alpha1.KeyorixSecret
		require.NoError(t, c.Get(context.Background(), types.NamespacedName{Name: "db", Namespace: "app"}, &ks))
		require.Len(t, ks.Status.Conditions, 1)
		assert.Equal(t, "UpstreamSecretGone", ks.Status.Conditions[0].Reason)
	})

	t.Run("clear_synced_copies clears", func(t *testing.T) {
		stub, srv := newKeyorixStub(t)
		r, c := newReconciler(t, nil, ksFixture(), tokenSecret())
		r.newClient = func(_, token string) valueFetcher { return keyorix.New(srv.URL, token) }
		target := types.NamespacedName{Name: "db-creds", Namespace: "app"}
		_, err := reconcile(t, r)
		require.NoError(t, err)
		var before corev1.Secret
		require.NoError(t, c.Get(context.Background(), target, &before))

		stub.fail(http.StatusConflict, "application/json", `{"success":false,"code":409,"error":"SecretSuspended","message":"m","details":{"clear_synced_copies":true}}`)
		_, err = reconcile(t, r)
		require.NoError(t, err)
		var cleared corev1.Secret
		require.NoError(t, c.Get(context.Background(), target, &cleared), "the Secret object is never deleted")
		assert.Empty(t, cleared.Data, "the suspension's request still clears the synced copies")
		assert.Equal(t, before.OwnerReferences, cleared.OwnerReferences)
	})
}
