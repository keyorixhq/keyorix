package dynamic

import (
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// Shared by the Kubernetes dial-guard tests (kubernetes_dialguard_test.go,
// kubernetes_dialguard_classes_test.go) and the S22 egress fuzz targets
// (kubernetes_egress_site_fuzz_test.go).

// acceptCounter counts TCP connections a listener accepts. Counting accepts is
// the effect that matters for a dial guard: a guard that refuses the dial leaves
// the count at zero, while one that merely rejected the response would not.
type acceptCounter struct {
	net.Listener
	n atomic.Int64
}

func (l *acceptCounter) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

// newCountingTLSServer starts a TLS API-server stand-in on loopback and returns
// it with its accept counter and its certificate as a PEM CA bundle.
func newCountingTLSServer(tb testing.TB) (srv *httptest.Server, accepts *acceptCounter, caPEM string) {
	tb.Helper()
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "stub", http.StatusInternalServerError)
	}))
	accepts = &acceptCounter{Listener: srv.Listener}
	srv.Listener = accepts
	srv.StartTLS()
	tb.Cleanup(srv.Close)
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	return srv, accepts, caPEM
}

func k8sAdminDSN(tb testing.TB, apiServer, caPEM string) string {
	tb.Helper()
	b, err := json.Marshal(k8sConfig{
		Namespace:      "default",
		ServiceAccount: "sa",
		APIServer:      apiServer,
		Token:          "admin-token",
		CACert:         caPEM,
	})
	require.NoError(tb, err)
	return string(b)
}
