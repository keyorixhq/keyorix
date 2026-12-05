package servercert

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
)

// CleartextGraceEndsRelease is ADR-126 2.8's release N+2 for the cleartext rule:
// the rule ships in v0.98.0 (release N), where an upgraded deployment is only
// warned; from this release on it is refused like a fresh install. The release
// the binary is, not the calendar, ends the grace period.
const CleartextGraceEndsRelease = "v0.100.0"

const (
	cleartextGraceEndsMajor = 0
	cleartextGraceEndsMinor = 100
)

// CleartextExposure is one enabled listener that serves cleartext on an address
// reachable from the network.
type CleartextExposure struct {
	Listener string // "HTTP" or "gRPC"
	Host     string // the bind address (config.ServerInstanceConfig.BindHost)
}

// CleartextOnNetwork lists the listeners the cleartext rule (ADR-126 2.7)
// refuses: enabled, TLS off, bound to an address other than loopback, while
// server.certificates.source is not proxy. In proxy mode cleartext on the
// network is the design, and the peer filter limits who it answers.
func CleartextOnNetwork(cfg *config.Config) []CleartextExposure {
	if cfg.Server.Certificates.Source == config.CertSourceProxy {
		return nil
	}
	var out []CleartextExposure
	for _, l := range listeners(cfg) {
		if l.inst.Enabled && !l.inst.TLS.Enabled && !IsLoopbackHost(l.inst.BindHost()) {
			out = append(out, CleartextExposure{Listener: l.name, Host: l.inst.BindHost()})
		}
	}
	return out
}

// ProxyCleartextSatisfiesRequireTLS decides whether a listener without TLS
// meets security.require_transport_tls because server.certificates.source is
// proxy (ADR-126 2.7, issue #5114): TLS ends at the proxy, so the cleartext
// listener is the intended shape, not a posture deviation. It is the one
// condition the start-up check (server checkTransportTLSPosture) and the
// posture report (server/admin collectTLSPosture) share.
//
// ok is true only for source proxy with a server.http.trusted_proxies list the
// peer filter can enforce (config.ProxyPeerPrefixes: non-empty, parsable, not
// wide enough to match every address). ok is false with a nil err when the
// source is not proxy (the requirement then needs TLS on the listener), and
// false with err, naming the setting to fix, when the proxy list is unusable.
//
// What this guarantees is only what the filter enforces (server/proxy_peer_filter.go):
// the TLS-less listener, HTTP and gRPC alike and on any bind address, answers
// loopback and the trusted proxy networks, and closes every other TCP peer
// before reading a byte. It does not encrypt the proxy-to-server hop: that hop
// stays cleartext and is as private as the network between the proxy and the
// server. The requirement is met as far as "no client reaches the cleartext
// listener except through the operator's own proxy", no further.
func ProxyCleartextSatisfiesRequireTLS(cfg *config.Config) (ok bool, err error) {
	if cfg.Server.Certificates.Source != config.CertSourceProxy {
		return false, nil
	}
	if _, err := config.ProxyPeerPrefixes(cfg.Server.HTTP.TrustedProxies); err != nil {
		return false, fmt.Errorf("proxy mode: %w", err)
	}
	return true, nil
}

// CleartextRuleError is the start-up refusal for the listeners
// CleartextOnNetwork found, in plain words with what to do; nil for none.
func CleartextRuleError(exposed []CleartextExposure) error {
	if len(exposed) == 0 {
		return nil
	}
	where := make([]string, len(exposed))
	for i, e := range exposed {
		where[i] = fmt.Sprintf("the %s listener on %s", e.Listener, e.Host)
	}
	return fmt.Errorf("%s serves cleartext (no TLS) on an address other machines can reach, so passwords, tokens and secret values would cross the network unencrypted. "+
		"Do one of: turn TLS on (server.certificates, or tls.enabled on the listener); bind the listener to 127.0.0.1 (its host setting); "+
		"or, if a TLS-terminating proxy or load balancer is in front, set server.certificates.source: proxy and list its addresses in server.http.trusted_proxies (the server then answers only those peers and loopback)",
		strings.Join(where, " and "))
}

// LoopbackNamesOnNetwork refuses, in every mode, an enabled listener bound to an
// address other than loopback while server.certificates.names lists only
// loopback names (ADR-126 2.7): clients on the network would get a name error.
// Without names (the legacy configuration, or proxy without names) it judges
// nothing.
func LoopbackNamesOnNetwork(cfg *config.Config) error {
	if len(cfg.Server.Certificates.Names) == 0 {
		return nil
	}
	names, err := localca.ParseNames(cfg.Server.Certificates.Names)
	if err != nil {
		return fmt.Errorf("server.certificates.names: %w", err)
	}
	if !names.LoopbackOnly() {
		return nil
	}
	for _, l := range listeners(cfg) {
		if l.inst.Enabled && !IsLoopbackHost(l.inst.BindHost()) {
			return fmt.Errorf("the %s listener is bound to %s, which other machines can reach, but server.certificates.names lists only %s: clients on the network would get a name error. "+
				"Add the name or address clients type to server.certificates.names, or bind the listener to 127.0.0.1",
				l.name, l.inst.BindHost(), strings.Join(names.All(), ", "))
		}
	}
	return nil
}

// CleartextGraceOpen reports whether this build (its release version, as
// internal/version.Version holds it) is still inside the cleartext rule's
// upgrade grace period, with the reason. A version that is not a release
// ("dev", empty, unparsable) is outside it: fail closed.
func CleartextGraceOpen(buildVersion string) (bool, string) {
	major, minor, err := releaseMajorMinor(buildVersion)
	if err != nil {
		return false, fmt.Sprintf("this build has no release version (%v), so the upgrade grace period does not apply", err)
	}
	if major > cleartextGraceEndsMajor || (major == cleartextGraceEndsMajor && minor >= cleartextGraceEndsMinor) {
		return false, fmt.Sprintf("the upgrade grace period ended with release %s (this is %s)", CleartextGraceEndsRelease, buildVersion)
	}
	return true, fmt.Sprintf("release %s still allows it; release %s refuses", buildVersion, CleartextGraceEndsRelease)
}

// releaseMajorMinor reads "v0.98.3", "0.98.3" or "v0.100.0-rc.1".
func releaseMajorMinor(v string) (int, int, error) {
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	if len(parts) < 3 {
		return 0, 0, errors.New("not of the form vMAJOR.MINOR.PATCH")
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || major < 0 || minor < 0 {
		return 0, 0, errors.New("not of the form vMAJOR.MINOR.PATCH")
	}
	return major, minor, nil
}

type listener struct {
	name string
	inst config.ServerInstanceConfig
}

func listeners(cfg *config.Config) []listener {
	return []listener{{"HTTP", cfg.Server.HTTP}, {"gRPC", cfg.Server.GRPC}}
}

// IsLoopbackHost reports whether a bind host is loopback: "localhost" or a
// loopback IP literal (config.validateBindHost allows nothing else besides IPs).
func IsLoopbackHost(h string) bool {
	return isLoopbackHost(h)
}
