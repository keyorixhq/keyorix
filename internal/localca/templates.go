package localca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"
)

// Lifetimes and margins fixed by ADR-126 2.3 and decision 10.
const (
	// DefaultCALifetime is the root's (and issuer's) lifetime: 5 years.
	DefaultCALifetime = 5 * 365 * 24 * time.Hour
	// DefaultLeafLifetime is the leaf lifetime: 90 days.
	DefaultLeafLifetime = 90 * 24 * time.Hour
	// DefaultRenewBefore is how long before expiry a leaf is renewed. The
	// renewal loop is the caller's; the constant lives here so the number is
	// stated once next to the lifetimes it belongs with.
	DefaultRenewBefore = 30 * 24 * time.Hour
	// NotBeforeBackdate is subtracted from "now" for every certificate, so
	// clients whose clock runs slightly behind accept it.
	NotBeforeBackdate = time.Hour

	rootMaxPathLen = 1
)

// RootTemplate is the self-signed root of ADR-126 2.3: CA, MaxPathLen 1,
// certificate signing only. lifetime 0 means DefaultCALifetime.
func RootTemplate(names []string, now time.Time, lifetime time.Duration) (*x509.Certificate, error) {
	nm, err := ParseNames(names)
	if err != nil {
		return nil, err
	}
	nb, na, err := window(now, lifetime, DefaultCALifetime)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Keyorix Private CA Root", Organization: []string{"Keyorix"}},
		NotBefore:             nb,
		NotAfter:              na,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            rootMaxPathLen,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	return t, applyConstraints(t, nm)
}

// IssuerTemplate is the intermediate ("issuer") of ADR-126 2.3: CA, MaxPathLen 0
// (MaxPathLenZero, so it cannot mint a further CA), serverAuth only, the same
// name constraints as the root. lifetime 0 means DefaultCALifetime; SignIssuer
// passes the root's remaining lifetime.
func IssuerTemplate(names []string, now time.Time, lifetime time.Duration) (*x509.Certificate, error) {
	nm, err := ParseNames(names)
	if err != nil {
		return nil, err
	}
	nb, na, err := window(now, lifetime, DefaultCALifetime)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Keyorix Private CA Issuer", Organization: []string{"Keyorix"}},
		NotBefore:             nb,
		NotAfter:              na,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return t, applyConstraints(t, nm)
}

// LeafTemplate is the server certificate of ADR-126 2.3: not a CA, serverAuth,
// SANs = names plus the loopback names, no CRL distribution point and no
// AIA/OCSP URL (an air-gapped client must never stall on a revocation fetch).
// lifetime 0 means DefaultLeafLifetime.
func LeafTemplate(names []string, now time.Time, lifetime time.Duration) (*x509.Certificate, error) {
	nm, err := ParseNames(names)
	if err != nil {
		return nil, err
	}
	nb, na, err := window(now, lifetime, DefaultLeafLifetime)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	dns, ips := nm.withLoopback()
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Keyorix server", Organization: []string{"Keyorix"}},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dns,
		IPAddresses:           ips,
	}, nil
}

// withLoopback returns the DNS names and IPs with localhost, 127.0.0.1 and ::1
// added once each. Loopback is always inside the constraints and the leaf SANs.
func (n Names) withLoopback() ([]string, []net.IP) {
	dns := append([]string(nil), n.dns...)
	if !contains(dns, "localhost") {
		dns = append(dns, "localhost")
	}
	ips := n.IPs()
	for _, lo := range []net.IP{net.IPv4(127, 0, 0, 1).To4(), net.IPv6loopback} {
		found := false
		for _, ip := range ips {
			if ip.Equal(lo) {
				found = true
				break
			}
		}
		if !found {
			ips = append(ips, lo)
		}
	}
	return dns, ips
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// window computes NotBefore (now minus NotBeforeBackdate) and NotAfter.
func window(now time.Time, lifetime, def time.Duration) (time.Time, time.Time, error) {
	if lifetime == 0 {
		lifetime = def
	}
	if lifetime < 0 {
		return time.Time{}, time.Time{}, newError(ProblemLifetimeInvalid, nil, nil,
			"the certificate lifetime must be positive, got %s", lifetime)
	}
	now = now.UTC().Truncate(time.Second)
	return now.Add(-NotBeforeBackdate), now.Add(lifetime), nil
}

// newSerial returns a random positive 127-bit serial number.
func newSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	for {
		s, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, newError(ProblemKeyGeneration, err, nil, "the system random source failed while choosing a certificate serial number")
		}
		if s.Sign() > 0 {
			return s, nil
		}
	}
}

// applyConstraints is filled in by the name-constraint step (ADR-126 2.3).
func applyConstraints(*x509.Certificate, Names) error { return nil }
