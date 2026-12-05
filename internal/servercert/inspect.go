package servercert

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/clockcheck"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/internal/tlsreload"
)

// Kind says how a Finding counts.
type Kind int

const (
	// KindInfo: a fact (source, fingerprint, days left).
	KindInfo Kind = iota
	// KindNotChecked: the certificate is not on disk (private-ca, acme) or not
	// Keyorix's (proxy), so this report cannot judge it.
	KindNotChecked
	// KindAdvisory: worth fixing, but the server starts (legacy certificate
	// checks, ADR-126 2.8; an implausible clock).
	KindAdvisory
	// KindExpiring: byo with fewer than RenewWarnWithin left; the server
	// starts, posture counts it as a deviation (ADR-126 2.5).
	KindExpiring
	// KindRefused: the server would refuse to start with this (or refuse it on
	// reload).
	KindRefused
)

// Finding is one line of the report, in plain words.
type Finding struct {
	Kind Kind
	Text string
}

// Report is what Inspect found. Source is server.certificates.source, "" for
// the legacy configuration (block absent).
type Report struct {
	Source   string
	Findings []Finding
}

func (r *Report) add(k Kind, format string, args ...any) {
	r.Findings = append(r.Findings, Finding{Kind: k, Text: fmt.Sprintf(format, args...)})
}

// ServedFile is a certificate file the TLS listeners serve from disk.
type ServedFile struct {
	CertFile, KeyFile string
	Listeners         string   // "HTTP", "gRPC" or "HTTP, gRPC"
	Hosts             []string // the bind hosts of those listeners
}

// ServedFiles lists, once each, the certificate files the enabled TLS
// listeners serve from disk, exactly as ListenerCertificate chooses them: the
// byo pair under source byo (the listeners' own cert_file is then unused),
// otherwise each listener's tls.cert_file; an auto_cert listener has none.
func ServedFiles(cfg *config.Config) []ServedFile {
	src := cfg.Server.Certificates.Source
	if src == config.CertSourcePrivateCA || src == config.CertSourceACME {
		return nil // served from memory: issued by the CA in the database, or by the ACME CA
	}
	var out []ServedFile
	idx := map[string]int{}
	for _, l := range []struct {
		name string
		inst config.ServerInstanceConfig
	}{{"HTTP", cfg.Server.HTTP}, {"gRPC", cfg.Server.GRPC}} {
		if !l.inst.Enabled || !l.inst.TLS.Enabled {
			continue
		}
		cert, key := l.inst.TLS.CertFile, l.inst.TLS.KeyFile
		if src == config.CertSourceBYO {
			cert, key = cfg.Server.Certificates.BYO.CertFile, cfg.Server.Certificates.BYO.KeyFile
		} else if l.inst.TLS.AutoCert {
			continue
		}
		if cert == "" {
			continue
		}
		if i, ok := idx[cert]; ok {
			out[i].Listeners += ", " + l.name
			out[i].Hosts = append(out[i].Hosts, l.inst.BindHost())
			continue
		}
		idx[cert] = len(out)
		out = append(out, ServedFile{CertFile: cert, KeyFile: key, Listeners: l.name, Hosts: []string{l.inst.BindHost()}})
	}
	return out
}

// Inspect judges, read-only, the certificate the server would serve under
// cfg, for `admin validate --posture` and `admin diagnose` (ADR-126 2.11,
// 2.12). Under source byo it loads the pair and runs the same Validator.Check
// as the server's start; the legacy configuration is reported as not declared
// and its certificate checks are advisory (ADR-126 2.8). It never reads a
// legacy key file: only byo needs the key, to check that it matches.
func Inspect(cfg *config.Config, buildDate string, now time.Time) Report {
	c := cfg.Server.Certificates
	r := Report{Source: c.Source}
	switch c.Source {
	case config.CertSourceBYO:
		inspectBYO(&r, cfg, buildDate, now)
		return r
	case "":
		r.add(KindInfo, "certificate source not declared (server.certificates is absent): the listeners serve their server.http.tls / server.grpc.tls files as before")
	case config.CertSourceProxy:
		r.add(KindNotChecked, "TLS terminated at proxy: certificate not observable by Keyorix")
	case config.CertSourcePrivateCA:
		r.add(KindInfo, "certificate source private-ca: the server issues and renews its own certificate from the private CA in the database; `keyorix-server admin tls status` shows the CA")
		return r
	case config.CertSourceACME:
		r.add(KindInfo, "certificate source acme: certificates for %s from %s, obtained and renewed by the server; `keyorix-server admin tls status` shows them",
			strings.Join(c.Names, ", "), c.ACME.ACMEDirectoryHost())
		return r
	default:
		r.add(KindAdvisory, "server.certificates.source is %s, which this build does not serve: the listeners serve their server.http.tls / server.grpc.tls files (checked below)", c.Source)
	}
	for _, f := range ServedFiles(cfg) {
		inspectLegacy(&r, f, buildDate, now)
	}
	return r
}

func inspectBYO(r *Report, cfg *config.Config, buildDate string, now time.Time) {
	c := cfg.Server.Certificates
	v, err := NewBYOValidator(c, buildDate)
	if err != nil {
		r.add(KindRefused, "source byo: %v", err)
		return
	}
	v.now = func() time.Time { return now }
	r.add(KindInfo, "certificate source: byo (%s, checked against %s)", c.BYO.CertFile, v.rootsFrom)
	// byo with auto_cert on the HTTP listener is refused at start
	// (ListenerCertificate), so it is never reported as fine. gRPC auto_cert is
	// refused by config validation whatever the source.
	if h := cfg.Server.HTTP; h.Enabled && h.TLS.Enabled && h.TLS.AutoCert {
		r.add(KindRefused, "server.http.tls.auto_cert is on but server.certificates.source is byo: the server would refuse to start; turn auto_cert off to serve the byo certificate, or use source acme")
	}
	files := ServedFiles(cfg)
	if len(files) == 0 {
		// The server never loads the pair then (ListenerCertificate is not
		// called), so judging it here would report a refusal the server does not make.
		r.add(KindInfo, "no TLS listener is enabled, so the byo certificate is not served or checked")
		return
	}
	pair, err := tlsreload.LoadPair(c.BYO.CertFile, c.BYO.KeyFile)
	if err != nil {
		r.add(KindRefused, "the byo pair does not load (%v): the server would not start; check the paths, that the key belongs to the certificate, and that this user can read both", err)
		return
	}
	res := v.Check(pair)
	for _, p := range res.Problems {
		r.add(KindRefused, "%s (the server would refuse to start with it, and refuses it on reload)", p.Detail)
	}
	for _, w := range res.Warnings {
		k := KindAdvisory
		if w.Expiring {
			k = KindExpiring
		}
		r.add(k, "%s", w.Text)
	}
	if res.Leaf != nil {
		r.add(KindInfo, "%s; compare it across replicas: each must serve the same certificate", describe(res.Leaf, now, "fingerprint "+res.Fingerprint))
		for _, f := range files {
			bindVersusSANs(r, f, res.Leaf)
		}
	}
}

func inspectLegacy(r *Report, f ServedFile, buildDate string, now time.Time) {
	leaf, err := ReadFirstCert(f.CertFile)
	if err != nil {
		r.add(KindAdvisory, "%s certificate %s cannot be read (%v): the listener will not start", f.Listeners, f.CertFile, err)
		return
	}
	r.add(KindInfo, "%s certificate %s: %s", f.Listeners, f.CertFile, describe(leaf, now, "fingerprint "+localca.Fingerprint(leaf.Raw)))
	if ok, floor := clockcheck.Plausible(now, buildDate); !ok {
		r.add(KindAdvisory, "%s", clockcheck.ImplausibleMessage(now, floor))
	} else if issue := clockcheck.CertWindowIssue(leaf, now, RenewWarnWithin); issue != "" {
		r.add(KindAdvisory, "%s: %s", f.CertFile, issue)
	}
	if len(SANs(leaf)) == 0 {
		r.add(KindAdvisory, "%s has only a common name (%q) and no subject alternative names: TLS clients ignore the common name, so they will get a name error", f.CertFile, leaf.Subject.CommonName)
		return
	}
	bindVersusSANs(r, f, leaf)
}

// bindVersusSANs: a listener reachable from the network whose certificate
// names only loopback is the "wrong name" failure of ADR-126 1.7, seen before a
// client sees it (ADR-126 2.11).
func bindVersusSANs(r *Report, f ServedFile, leaf *x509.Certificate) {
	sans := SANs(leaf)
	if len(sans) == 0 || !loopbackOnly(leaf) {
		return
	}
	for _, h := range f.Hosts {
		if !isLoopbackHost(h) {
			r.add(KindAdvisory, "the server listens on %s but its certificate names only %s: clients on the network will get a name error",
				h, strings.Join(sans, ", "))
			return
		}
	}
}

func loopbackOnly(c *x509.Certificate) bool {
	for _, d := range c.DNSNames {
		if !strings.EqualFold(d, "localhost") {
			return false
		}
	}
	for _, ip := range c.IPAddresses {
		if !ip.IsLoopback() {
			return false
		}
	}
	return true
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// describe words a certificate's names and remaining lifetime.
func describe(c *x509.Certificate, now time.Time, id string) string {
	names := strings.Join(SANs(c), ", ")
	if names == "" {
		names = "no subject alternative names"
	}
	days := int(c.NotAfter.Sub(now).Hours() / 24)
	return fmt.Sprintf("%s, for %s, expires %s (%d days left)", id, names, c.NotAfter.UTC().Format("2006-01-02"), days)
}

// ReadFirstCert reads the first certificate of a PEM file, bounded like
// tlsreload's reads: a regular file only (a mis-pointed FIFO or device is
// refused, not waited on) and at most maxBundleSize bytes.
func ReadFirstCert(path string) (*x509.Certificate, error) {
	f, _, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBundleSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBundleSize {
		return nil, fmt.Errorf("larger than %d bytes", maxBundleSize)
	}
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
	return nil, fmt.Errorf("no PEM certificate in it")
}
