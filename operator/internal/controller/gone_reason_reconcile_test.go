package controller

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	secretsv1alpha1 "github.com/keyorixhq/keyorix/operator/api/v1alpha1"
	"github.com/keyorixhq/keyorix/operator/internal/keyorix"
)

// INV-KOP-gone-only-on-server-reason, end to end through the real HTTP client: under
// prunePolicy=Delete a 404 WITHOUT details.reason "secret_not_found" (a server without
// the route, a proxy, a wrong base path) keeps the previously synced target Secret, fails
// the CR with SyncError and returns the error so the workqueue retries with backoff; the
// server's reasoned 404 still wipes it. Not verified here: the server side of the marker.
func TestReconcile_PlainNotFoundKeepsTarget_ReasonWipes(t *testing.T) {
	const (
		plain404    = `{"error":"NotFound","message":"not found"}`
		reasoned404 = `{"error":"NotFound","message":"Resource not found","code":404,"details":{"reason":"secret_not_found"}}`
	)
	var mode atomic.Value // "ok", "plain" or "reasoned"
	mode.Store("ok")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case "plain":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(plain404))
		case "reasoned":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(reasoned404))
		default:
			_, _ = w.Write([]byte(`{"data":{"secret":{},"value":"v-` + r.URL.Query().Get("ref") + `"}}`))
		}
	}))
	defer srv.Close()

	r, c := newReconciler(t, nil, ksFixture(), tokenSecret())
	r.newClient = func(_, token string) valueFetcher { return keyorix.New(srv.URL, token) }
	target := types.NamespacedName{Name: "db-creds", Namespace: "app"}

	_, err := reconcile(t, r)
	require.NoError(t, err)
	var before corev1.Secret
	require.NoError(t, c.Get(context.Background(), target, &before), "precondition: the target Secret was synced")

	// A plain 404: not gone. The Secret and its values stay; the CR reports SyncError and
	// the error is returned for backoff.
	mode.Store("plain")
	_, err = reconcile(t, r)
	require.Error(t, err, "a plain 404 is surfaced and retried with backoff")
	assert.False(t, errors.Is(err, keyorix.ErrSecretGone), "a plain 404 is not gone: %v", err)
	assert.False(t, errors.Is(err, keyorix.ErrUnauthorized))
	assert.Contains(t, err.Error(), "the server did not recognise the request")
	var after corev1.Secret
	require.NoError(t, c.Get(context.Background(), target, &after), "a plain 404 must not wipe the target Secret")
	assert.Equal(t, before.Data, after.Data, "a plain 404 must not alter the synced values")
	var ks secretsv1alpha1.KeyorixSecret
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Name: "db", Namespace: "app"}, &ks))
	require.Len(t, ks.Status.Conditions, 1)
	assert.Equal(t, metav1.ConditionFalse, ks.Status.Conditions[0].Status)
	assert.Equal(t, "SyncError", ks.Status.Conditions[0].Reason)

	// The server's reasoned 404: gone, and prunePolicy=Delete wipes the target.
	mode.Store("reasoned")
	_, err = reconcile(t, r)
	require.Error(t, err)
	assert.True(t, errors.Is(err, keyorix.ErrSecretGone), "the reasoned 404 is gone: %v", err)
	assert.Error(t, c.Get(context.Background(), target, &after), "the reasoned 404 wipes the target Secret")
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Name: "db", Namespace: "app"}, &ks))
	require.Len(t, ks.Status.Conditions, 1)
	assert.Equal(t, "UpstreamSecretGone", ks.Status.Conditions[0].Reason)
}
