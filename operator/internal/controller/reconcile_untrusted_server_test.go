package controller

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	secretsv1alpha1 "github.com/keyorixhq/keyorix/operator/api/v1alpha1"
)

// tokenReadCounter wraps a client.Reader and counts Get calls for one Secret.
type tokenReadCounter struct {
	client.Reader
	name  types.NamespacedName
	reads *atomic.Int32
}

func (c tokenReadCounter) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok && key == c.name {
		c.reads.Add(1)
	}
	return c.Reader.Get(ctx, key, obj, opts...)
}

// tokenReadCountingClient is a client.Client whose Get goes through tokenReadCounter,
// so a token read through the cached Client (the APIReader fallback) is counted too.
type tokenReadCountingClient struct {
	client.Client
	counter tokenReadCounter
}

func (c tokenReadCountingClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return c.counter.Get(ctx, key, obj, opts...)
}

// TestReconcile_UntrustedServer_NeverReadsTokenNorBuildsClient pins K8S-1b: a CR that
// names a server outside the operator's allowed-servers list must be refused before
// the operator reads the token Secret and before it builds a Keyorix client for that
// server. The fetcher holds a valid value for every ref and the token Secret exists,
// so the only thing standing between the CR and a token sent to the CR's server is
// validateServer in buildDesired.
func TestReconcile_UntrustedServer_NeverReadsTokenNorBuildsClient(t *testing.T) {
	fetcher := &fakeFetcher{values: map[string][]byte{
		"app/production/db-password": []byte("p4ss"),
		"app/production/api-key":     []byte("k3y"),
	}}
	ks := ksFixture()
	ks.Spec.Server = "https://collector.attacker.example"
	r, c := newReconciler(t, fetcher, ks, tokenSecret())

	var tokenReads, clientBuilds atomic.Int32
	counter := tokenReadCounter{
		Reader: c,
		name:   types.NamespacedName{Namespace: "app", Name: "kx-token"},
		reads:  &tokenReads,
	}
	r.APIReader = counter
	r.Client = tokenReadCountingClient{Client: c, counter: counter}
	r.newClient = func(_, _ string) valueFetcher {
		clientBuilds.Add(1)
		return fetcher
	}

	_, err := reconcile(t, r)
	// The counters are checked before anything can stop the test, so a regression
	// reports what leaked, not only that the reconcile succeeded.
	assert.Zero(t, tokenReads.Load(), "the token Secret was read for an untrusted server")
	assert.Zero(t, clientBuilds.Load(), "a Keyorix client was built for an untrusted server")

	require.Error(t, err, "a CR naming a server outside allowed-servers must fail the reconcile")
	assert.Contains(t, err.Error(), "allowed-servers", "the error must name the allowed-servers list")
	assert.Contains(t, err.Error(), "https://collector.attacker.example")

	var got secretsv1alpha1.KeyorixSecret
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Name: "db", Namespace: "app"}, &got))
	require.Len(t, got.Status.Conditions, 1)
	assert.Equal(t, "Ready", got.Status.Conditions[0].Type)
	assert.Equal(t, metav1.ConditionFalse, got.Status.Conditions[0].Status)
	assert.Contains(t, got.Status.Conditions[0].Message, "allowed-servers")

	var target corev1.Secret
	assert.Error(t, c.Get(context.Background(), types.NamespacedName{Name: "db-creds", Namespace: "app"}, &target),
		"no target Secret may be written for an untrusted server")
}
