package tlsmetrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var proxyPeerRefused = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "keyorix_proxy_peer_refused_total",
	Help: "Connections a cleartext listener (http|grpc) closed in proxy mode (server.certificates.source: proxy, ADR-126 2.7) because the peer is neither loopback nor in server.http.trusted_proxies. Any increase means a client reached the server around its TLS-terminating proxy, or trusted_proxies misses a proxy address.",
}, []string{"listener"})

// ProxyPeerRefused counts one connection refused by the proxy-mode peer filter.
// listener is HTTP or GRPC.
func ProxyPeerRefused(listener string) {
	proxyPeerRefused.WithLabelValues(listener).Inc()
}
