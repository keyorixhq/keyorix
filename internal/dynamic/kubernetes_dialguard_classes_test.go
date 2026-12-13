//go:build !nok8s

package dynamic

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// k8sGuardRefusal is in every netutil.Dialer refusal as it reaches the engine's
// caller (netutil.TextDialRefused after SafeTransportError), and is the marker the
// egressref oracle reads. A timeout or a refused connection never carries it.
const k8sGuardRefusal = "disallowed address"

// k8sRevocableAdminDSN is k8sAdminDSN with "revocable":true, so Revoke dials the
// API server (to delete the per-lease bound Secret) instead of returning early.
func k8sRevocableAdminDSN(t *testing.T, apiServer, caPEM string) string {
	t.Helper()
	var cfg k8sConfig
	require.NoError(t, json.Unmarshal([]byte(k8sAdminDSN(t, apiServer, caPEM)), &cfg))
	cfg.Revocable = true
	b, err := json.Marshal(cfg)
	require.NoError(t, err)
	return string(b)
}

// k8sEngineCalls are the two engine entry points that dial the explicit api_server.
var k8sEngineCalls = []struct {
	name string
	call func(ctx context.Context, eng CredentialEngine, adminDSN string) error
}{
	{"Issue", func(ctx context.Context, eng CredentialEngine, adminDSN string) error {
		_, _, err := eng.Issue(ctx, adminDSN, "", time.Hour)
		return err
	}},
	{"Revoke", func(ctx context.Context, eng CredentialEngine, adminDSN string) error {
		return eng.Revoke(ctx, adminDSN, "keyorix-dyn-lease")
	}},
}

// TestKubernetesEngine_DialGuardAddressClasses extends TestKubernetesEngine_DialGuard
// to every address class the other dynamic-secret engines refuse (S21 in
// docs/security/egress-inventory.md), for both Issue and Revoke: loopback,
// link-local (cloud metadata), RFC-1918, CGNAT, IPv6 ULA and an IPv4-mapped
// metadata address as a literal api_server, and a registered hostname that
// resolves to a private address at dial time (DNS rebinding, through the
// dialResolve seam, not a real DNS server).
//
// Only loopback can host a listener in a test, so the effect assertion (accept
// count) is made on loopback, with and without allow_private_network_targets.
// For the other classes the refusal must come from the guard itself (its
// refusal text, k8sGuardRefusal), which a timeout or a refused connection would
// not produce. The transport-level encoding sweep is
// FuzzKubernetesAPIServerEgressParity.
func TestKubernetesEngine_DialGuardAddressClasses(t *testing.T) {
	t.Run("loopback: accept count", func(t *testing.T) {
		for _, op := range k8sEngineCalls {
			for _, allow := range []bool{false, true} {
				srv, accepts, ca := newCountingTLSServer(t)
				eng, err := New("kubernetes", allow, false)
				require.NoError(t, err)
				err = op.call(t.Context(), eng, k8sRevocableAdminDSN(t, srv.URL, ca))
				require.Error(t, err, "%s: the stub API server answers 500", op.name)
				if allow {
					require.Positive(t, accepts.n.Load(), "%s: with allow_private_network_targets the loopback API server must be dialled", op.name)
					require.NotContains(t, err.Error(), k8sGuardRefusal, "%s: opt-out set, yet the guard refused", op.name)
				} else {
					require.Zero(t, accepts.n.Load(), "%s: the loopback API server accepted a connection with private targets disallowed", op.name)
					require.ErrorContains(t, err, k8sGuardRefusal, "%s: the guard, not a later failure, must be what stopped it", op.name)
				}
			}
		}
	})

	literals := []struct{ name, apiServer string }{
		{"loopback IPv6", "https://[::1]:6443"},
		{"link-local IPv4 (cloud metadata)", "https://169.254.169.254"},
		{"link-local IPv6", "https://[fe80::1]:6443"},
		{"RFC-1918 10/8", "https://10.0.0.5:6443"},
		{"RFC-1918 172.16/12", "https://172.16.0.1:6443"},
		{"RFC-1918 192.168/16", "https://192.168.1.10:6443"},
		{"CGNAT 100.64/10", "https://100.64.0.1:6443"},
		{"IPv6 ULA", "https://[fd00::1]:6443"},
		{"IPv4-mapped cloud metadata", "https://[::ffff:169.254.169.254]"},
	}
	_, _, ca := newCountingTLSServer(t)
	for _, tc := range literals {
		for _, op := range k8sEngineCalls {
			t.Run(tc.name+"/"+op.name, func(t *testing.T) {
				eng, err := New("kubernetes", false, false)
				require.NoError(t, err)
				// Bounded so that an unguarded dial to an unroutable address fails
				// fast instead of waiting for the 30 s client timeout.
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				err = op.call(ctx, eng, k8sRevocableAdminDSN(t, tc.apiServer, ca))
				require.ErrorContains(t, err, k8sGuardRefusal, "%s must be refused by the dial guard", tc.apiServer)
			})
		}
	}

	rebound := []struct {
		name    string
		answers []string
	}{
		{"hostname rebound to RFC-1918", []string{"10.0.0.5"}},
		{"hostname rebound to cloud metadata", []string{"169.254.169.254"}},
		{"hostname rebound to loopback IPv6", []string{"::1"}},
		{"hostname rebound to IPv6 ULA", []string{"fd00::1"}},
		{"hostname with a mixed public and private answer", []string{"8.8.8.8", "10.0.0.5"}},
	}
	for _, tc := range rebound {
		for _, op := range k8sEngineCalls {
			t.Run(tc.name+"/"+op.name, func(t *testing.T) {
				orig := dialResolve
				t.Cleanup(func() { dialResolve = orig })
				var resolved atomic.Int64
				var resolvedHost atomic.Value // written on net/http's dial goroutine, asserted below
				dialResolve = func(_ context.Context, host string) ([]net.IPAddr, error) {
					resolved.Add(1)
					resolvedHost.Store(host)
					var out []net.IPAddr
					for _, a := range tc.answers {
						out = append(out, net.IPAddr{IP: net.ParseIP(a)})
					}
					return out, nil
				}
				eng, err := New("kubernetes", false, false)
				require.NoError(t, err)
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				err = op.call(ctx, eng, k8sRevocableAdminDSN(t, "https://k8s.rebind.test:6443", ca))
				require.ErrorContains(t, err, k8sGuardRefusal, "a hostname resolving to %v must be refused at dial time", tc.answers)
				// An unguarded client never asks dialResolve, so without this the
				// refusal could not be told apart from a failed real lookup.
				require.Positive(t, resolved.Load(), "the dial path never consulted the guard's resolver")
				require.Equal(t, "k8s.rebind.test", resolvedHost.Load())
				// The resolved address is DNS-controlled data; the error keeps it out.
				for _, a := range tc.answers {
					require.False(t, strings.Contains(err.Error(), a), "error text %q repeats the resolved address %s", err, a)
				}
			})
		}
	}
}
