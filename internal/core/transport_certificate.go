// transport_certificate.go -- the `transport-certificate` compliance control
// (ADR-126 2.12, issue #5080): the certificate the server itself presents to its
// clients, judged from the live certificate source. It is a control of its own,
// not part of "certificate-hygiene": that one covers certificate-typed secrets,
// and a healthy listener certificate must never turn an unscanned secret
// population into a pass (the #397 false-pass class).
//
// internal/core knows no configuration and no TLS listener. The running server
// installs an observer (SetTransportCertificateObserver) that reports what it
// serves as plain data, and EvaluateControls judges that data against the
// posture's own clock (GeneratedAt), so a test injects the date and never waits.
package core

import (
	"fmt"
	"strings"
	"time"
)

const (
	// transportCertGapWithin is how little validity left makes the control a Gap
	// (ADR-126 2.12: "less than 7 days").
	transportCertGapWithin = 7 * 24 * time.Hour
	// transportCertSoonWithin is the margin the detail line says "renew soon"
	// inside. The ADR names Pass above 30 days and Gap below 7; in between the
	// control stays a Pass (the certificate is valid, and a private-ca leaf is
	// renewed in this window) and the detail says how long is left.
	transportCertSoonWithin = 30 * 24 * time.Hour
)

// TransportCertificate is the public description of the leaf the server serves.
// It carries no key material and no fingerprint.
type TransportCertificate struct {
	NotBefore    time.Time
	NotAfter     time.Time
	KeyAlgorithm string
	KeySizeBits  int
	// NamesChecked is true when server.certificates.names was configured, so
	// MissingNames is a verdict; without names (legacy) nothing was checked.
	NamesChecked bool
	// MissingNames are the configured names the certificate's SANs do not cover.
	MissingNames []string
}

// TransportCertificateObservation is what the running server reports about its
// own transport security.
type TransportCertificateObservation struct {
	// Source is server.certificates.source: "" (not declared: the legacy
	// behaviour), "private-ca", "byo", "acme" or "proxy".
	Source string
	// TLSEnabled is true when an enabled listener has TLS on.
	TLSEnabled bool
	// CleartextListeners describes each enabled listener that serves cleartext on
	// an address other machines can reach ("the HTTP listener on 0.0.0.0").
	CleartextListeners []string
	// CleartextGraceEndsRelease is set only while the ADR-126 upgrade grace period
	// is open (cleartext is allowed with a warning): the release that ends it.
	// Empty means the grace period is over or never applied.
	CleartextGraceEndsRelease string
	// Listeners holds one reading per enabled TLS listener. Each listener serves
	// its own certificate (under the legacy source, its own tls.cert_file), so the
	// control judges every one and the worst verdict wins.
	Listeners []TransportListenerCertificate
	// Unobservable says, in words, why no listener was read although TLS is on
	// (the source as a whole has no certificate to read, e.g. acme).
	Unobservable string
}

// TransportListenerCertificate is what one TLS listener serves.
type TransportListenerCertificate struct {
	// Listener is "HTTP" or "gRPC".
	Listener string
	// Certificate is the listener's live leaf, nil when none is observable.
	Certificate *TransportCertificate
	// Unobservable says, in words, why Certificate is nil.
	Unobservable string
}

// TransportCertificateObserver reads the observation at the moment it is called.
type TransportCertificateObserver func() TransportCertificateObservation

// SetTransportCertificateObserver installs the live reader of the server's own
// certificate. It is set once at start-up, before the posture is served; nil (a
// process without a TLS listener to read) leaves the control Unknown.
func (c *KeyorixCore) SetTransportCertificateObserver(o TransportCertificateObserver) {
	c.transportCertificateObserver = o
}

// observeTransportCertificate is the posture's reading, nil without an observer.
func (c *KeyorixCore) observeTransportCertificate() *TransportCertificateObservation {
	if c.transportCertificateObserver == nil {
		return nil
	}
	o := c.transportCertificateObserver()
	return &o
}

func transportCertificateStatus(p *CompliancePosture) ControlStatus {
	s, _ := transportCertificateVerdict(p)
	return s
}

func transportCertificateDetail(p *CompliancePosture) string {
	_, d := transportCertificateVerdict(p)
	return d
}

// transportCertificateVerdict is the control's status and detail for p. It reads
// the clock from p.GeneratedAt.
func transportCertificateVerdict(p *CompliancePosture) (ControlStatus, string) {
	o := p.TransportCertificate
	if o == nil || p.GeneratedAt.IsZero() {
		return ControlStatusUnknown, "UNKNOWN — the live transport certificate is observed only inside the running server; this process cannot read one"
	}

	// Cleartext on the network comes first: no certificate makes it right.
	if len(o.CleartextListeners) > 0 {
		where := strings.Join(o.CleartextListeners, " and ")
		if o.CleartextGraceEndsRelease != "" {
			return ControlStatusGap, fmt.Sprintf("DEVIATION (upgrade grace period, ends with release %s) — %s serves cleartext (no TLS) on the network, so passwords, tokens and secret values cross it unencrypted. "+
				"Allowed only during the grace period; from release %s the server refuses to start like this. Turn TLS on (server.certificates) or set server.certificates.source: proxy with server.http.trusted_proxies",
				o.CleartextGraceEndsRelease, where, o.CleartextGraceEndsRelease)
		}
		return ControlStatusGap, fmt.Sprintf("%s serves cleartext (no TLS) on the network, so passwords, tokens and secret values cross it unencrypted. "+
			"Turn TLS on (server.certificates) or set server.certificates.source: proxy with server.http.trusted_proxies", where)
	}

	if o.Source == "proxy" {
		return ControlStatusUnknown, "UNKNOWN — TLS terminated at the proxy: the certificate is not observable by Keyorix"
	}
	if len(o.Listeners) == 0 {
		if !o.TLSEnabled {
			return ControlStatusNotConfigured, "no listener serves TLS, and none is reachable from the network (loopback only)"
		}
		why := o.Unobservable
		if why == "" {
			why = "no certificate could be read from the certificate source"
		}
		return ControlStatusUnknown, "UNKNOWN — " + why
	}

	return judgeTransportListeners(o, p.GeneratedAt)
}

// transportStatusRank orders the per-listener verdicts: a Gap on any listener is
// the control's Gap, a listener that could not be read keeps the control Unknown
// even when the other passes, and only every listener passing is a Pass.
func transportStatusRank(s ControlStatus) int {
	switch s {
	case ControlStatusGap:
		return 2
	case ControlStatusUnknown:
		return 1
	default:
		return 0
	}
}

// judgeTransportListeners judges every listener's leaf at now; the worst verdict
// wins and the detail names each listener that has it.
func judgeTransportListeners(o *TransportCertificateObservation, now time.Time) (ControlStatus, string) {
	worst := ControlStatusPass
	var details []string
	for _, l := range o.Listeners {
		var s ControlStatus
		var d string
		if l.Certificate == nil {
			why := l.Unobservable
			if why == "" {
				why = "no certificate could be read from the certificate source"
			}
			s, d = ControlStatusUnknown, why
		} else {
			s, d = judgeTransportCertificate(o.Source, l.Certificate, now)
		}
		d = "the " + l.Listener + " listener: " + d
		switch r, w := transportStatusRank(s), transportStatusRank(worst); {
		case r > w:
			worst, details = s, []string{d}
		case r == w:
			details = append(details, d)
		}
	}
	detail := strings.Join(details, "; ")
	if worst == ControlStatusUnknown {
		detail = "UNKNOWN — " + detail
	}
	return worst, detail
}

// judgeTransportCertificate judges one live leaf at now.
func judgeTransportCertificate(source string, c *TransportCertificate, now time.Time) (ControlStatus, string) {
	left := c.NotAfter.Sub(now)
	switch {
	case now.After(c.NotAfter):
		return ControlStatusGap, fmt.Sprintf("the server certificate expired on %s", c.NotAfter.UTC().Format("2006-01-02"))
	case now.Before(c.NotBefore):
		return ControlStatusGap, fmt.Sprintf("the server certificate is not valid until %s", c.NotBefore.UTC().Format("2006-01-02"))
	case left < transportCertGapWithin:
		return ControlStatusGap, fmt.Sprintf("the server certificate expires in %s (on %s)", daysLeft(left), c.NotAfter.UTC().Format("2006-01-02"))
	case c.NamesChecked && len(c.MissingNames) > 0:
		return ControlStatusGap, fmt.Sprintf("the server certificate does not cover %s of server.certificates.names; clients using them get a name error", strings.Join(c.MissingNames, ", "))
	}
	detail := fmt.Sprintf("%s, %s, expires %s (%s left)", sourceWords(source), c.KeyAlgorithm, c.NotAfter.UTC().Format("2006-01-02"), daysLeft(left))
	if left < transportCertSoonWithin {
		detail += "; renew soon"
	}
	if !c.NamesChecked {
		detail += "; server.certificates.names is not declared, so names are not checked"
	}
	return ControlStatusPass, detail
}

func sourceWords(source string) string {
	switch source {
	case "":
		return "certificate source not declared (legacy)"
	case "private-ca":
		return "certificate from the private CA"
	case "byo":
		return "certificate supplied by the operator (byo)"
	default:
		return "certificate source " + source
	}
}

func daysLeft(d time.Duration) string {
	days := int(d / (24 * time.Hour))
	if days == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", days)
}
