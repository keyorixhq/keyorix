// Package acmefake is an in-process ACME CA (RFC 8555) for tests of source
// acme (ADR-126 PR-11): directory, accounts (with external account binding
// checked by HMAC), orders, and real TLS-ALPN-01 and HTTP-01 validation
// against the server under test. It issues from its own throwaway CA. The
// sandbox and CI have no route to a real ACME CA, so every acme test runs
// against this; the real Let's Encrypt staging run is an e2e VM item.
//
// Test code only: nothing in the server imports it.
package acmefake

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Issued is one certificate the fake CA signed.
type Issued struct {
	Domains  []string
	Serial   string
	NotAfter time.Time
}

// CA is the fake ACME CA. Configure its fields before the first request.
type CA struct {
	// TLSALPNAddr returns the address the CA connects to for a domain's
	// TLS-ALPN-01 validation (the "port 443" of the domain); "" = no route.
	TLSALPNAddr func(domain string) string
	// HTTP01Addr returns the address for HTTP-01 (the "port 80"); "" = no route.
	HTTP01Addr func(domain string) string
	// RequireEAB makes newAccount refuse a registration without a binding
	// signed by EABKey under EABKeyID.
	RequireEAB bool
	EABKeyID   string
	EABKey     []byte
	// CertLifetime is the lifetime of issued certificates (default 90 days).
	CertLifetime time.Duration
	// FailOrders makes every new order fail at once (a CA refusing orders).
	FailOrders atomic.Bool

	srv    *httptest.Server
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	mu         sync.Mutex
	seq        int
	accounts   map[string]map[string]any // account URL -> JWK
	byThumb    map[string]string         // JWK thumbprint -> account URL
	orders     map[string]*order
	authzs     map[string]*authz
	chals      map[string]*challenge
	certs      map[string][]byte
	issued     []Issued
	validated  []string
	eabUsed    int
	registered int
	failed     int
}

type order struct {
	id, status, certURL string
	account             string
	domains             []string
	authzURLs           []string
}

type authz struct {
	id, status, domain, orderID string
	chals                       []string
}

type challenge struct {
	id, typ, token, status, authzID string
}

// New starts the fake CA on a loopback TLS listener; it stops with the test.
func New(t testing.TB) *CA {
	t.Helper()
	c := &CA{
		accounts: map[string]map[string]any{}, byThumb: map[string]string{},
		orders: map[string]*order{}, authzs: map[string]*authz{}, chals: map[string]*challenge{}, certs: map[string][]byte{},
	}
	var err error
	if c.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "acmefake issuing CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &c.caKey.PublicKey, c.caKey)
	if err != nil {
		t.Fatal(err)
	}
	if c.caCert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	return c
}

// DirectoryURL is the ACME directory URL.
func (c *CA) DirectoryURL() string { return c.srv.URL + "/directory" }

// HTTPClient trusts the fake CA's own TLS listener.
func (c *CA) HTTPClient() *http.Client { return c.srv.Client() }

// Roots holds the CA that signs issued certificates.
func (c *CA) Roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.caCert)
	return p
}

// Issued returns the certificates signed so far.
func (c *CA) Issued() []Issued {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Issued(nil), c.issued...)
}

// Validated returns the challenge types that passed, in order.
func (c *CA) Validated() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.validated...)
}

// Registrations returns how many accounts were created, and how many of
// them carried a valid external account binding.
func (c *CA) Registrations() (accounts, withEAB int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.registered, c.eabUsed
}

// FailedOrders returns how many orders were refused while FailOrders was set.
func (c *CA) FailedOrders() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failed
}

// IssueEntry signs a certificate for domain directly (no order) and returns
// it in autocert's cache format (EC key, then the chain): a certificate an
// earlier run obtained, to seed a cache with.
func (c *CA) IssueEntry(t testing.TB, domain string, lifetime time.Duration) []byte {
	t.Helper()
	now := time.Now()
	return c.IssueEntryValidity(t, domain, now.Add(-time.Minute), now.Add(lifetime))
}

// IssueEntryValidity is IssueEntry for a certificate valid from notBefore to
// notAfter: one issued earlier in its lifetime, such as a 90-day certificate
// with 10 days left.
func (c *CA) IssueEntryValidity(t testing.TB, domain string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.caCert, &key.PublicKey, c.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.caCert.Raw})
	return buf.Bytes()
}

func (c *CA) url(path string) string { return c.srv.URL + path }

func (c *CA) nextID() string {
	c.seq++
	return fmt.Sprint(c.seq)
}

func (c *CA) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprint(time.Now().UnixNano()))))
	if r.URL.Path == "/directory" {
		writeJSON(w, http.StatusOK, map[string]any{
			"newNonce": c.url("/nonce"), "newAccount": c.url("/new-account"), "newOrder": c.url("/new-order"),
			"revokeCert": c.url("/revoke"), "keyChange": c.url("/key-change"),
			"meta": map[string]any{"termsOfService": c.url("/terms"), "externalAccountRequired": c.RequireEAB},
		})
		return
	}
	if r.URL.Path == "/nonce" {
		w.WriteHeader(http.StatusOK)
		return
	}
	jws, err := parseJWS(r.Body)
	if err != nil {
		problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.URL.Path == "/new-account" {
		c.newAccount(w, jws)
		return
	}
	acct, ok := c.accounts[jws.kid]
	if !ok {
		problem(w, http.StatusUnauthorized, "accountDoesNotExist", "unknown kid")
		return
	}
	if err := jws.verify(acct); err != nil {
		problem(w, http.StatusUnauthorized, "malformed", err.Error())
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/new-order":
		c.newOrder(w, jws)
	case len(parts) == 2 && parts[0] == "authz":
		c.getAuthz(w, parts[1], jws)
	case len(parts) == 2 && parts[0] == "chal":
		c.accept(w, parts[1], jws.kid)
	case len(parts) == 2 && parts[0] == "order":
		c.getOrder(w, parts[1])
	case len(parts) == 2 && parts[0] == "finalize":
		c.finalize(w, parts[1], jws)
	case len(parts) == 2 && parts[0] == "cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(c.certs[parts[1]]) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter -- a PEM chain (application/pem-certificate-chain) from the test-only fake CA, not HTML
	case len(parts) == 2 && parts[0] == "account":
		writeJSON(w, http.StatusOK, map[string]any{"status": "valid"})
	default:
		problem(w, http.StatusNotFound, "malformed", "no such resource "+r.URL.Path)
	}
}

func (c *CA) newAccount(w http.ResponseWriter, jws *jws) {
	if jws.jwk == nil {
		problem(w, http.StatusBadRequest, "malformed", "newAccount needs a jwk")
		return
	}
	if err := jws.verify(jws.jwk); err != nil {
		problem(w, http.StatusUnauthorized, "malformed", err.Error())
		return
	}
	thumb := thumbprint(jws.jwk)
	if u, ok := c.byThumb[thumb]; ok {
		w.Header().Set("Location", u)
		writeJSON(w, http.StatusOK, map[string]any{"status": "valid"})
		return
	}
	var req struct {
		TermsAgreed bool            `json:"termsOfServiceAgreed"`
		EAB         json.RawMessage `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(jws.payload, &req); err != nil {
		problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	if !req.TermsAgreed {
		problem(w, http.StatusBadRequest, "userActionRequired", "terms of service not agreed")
		return
	}
	withEAB := false
	if len(req.EAB) > 0 {
		if err := c.checkEAB(req.EAB, jws); err != nil {
			problem(w, http.StatusUnauthorized, "unauthorized", "external account binding: "+err.Error())
			return
		}
		withEAB = true
	} else if c.RequireEAB {
		problem(w, http.StatusUnauthorized, "externalAccountRequired", "this CA requires external account binding")
		return
	}
	u := c.url("/account/" + c.nextID())
	c.accounts[u] = jws.jwk
	c.byThumb[thumb] = u
	c.registered++
	if withEAB {
		c.eabUsed++
	}
	w.Header().Set("Location", u)
	writeJSON(w, http.StatusCreated, map[string]any{"status": "valid"})
}

// checkEAB verifies the RFC 8555 7.3.4 binding: an HS256 JWS over the
// account JWK, by the configured key id and key, for the newAccount URL.
func (c *CA) checkEAB(raw json.RawMessage, outer *jws) error {
	var e struct{ Protected, Payload, Signature string }
	if err := json.Unmarshal(raw, &e); err != nil {
		return err
	}
	ph, err := base64.RawURLEncoding.DecodeString(e.Protected)
	if err != nil {
		return err
	}
	var hdr struct{ Alg, Kid, URL string }
	if err := json.Unmarshal(ph, &hdr); err != nil {
		return err
	}
	if hdr.Alg != "HS256" || hdr.Kid != c.EABKeyID || hdr.URL != c.url("/new-account") {
		return fmt.Errorf("wrong binding header")
	}
	mac := hmac.New(sha256.New, c.EABKey)
	mac.Write([]byte(e.Protected + "." + e.Payload))
	sig, err := base64.RawURLEncoding.DecodeString(e.Signature)
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return fmt.Errorf("bad binding signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(e.Payload)
	if err != nil {
		return err
	}
	var bound map[string]any
	if err := json.Unmarshal(payload, &bound); err != nil || thumbprint(bound) != thumbprint(outer.jwk) {
		return fmt.Errorf("binding is for another account key")
	}
	return nil
}

func (c *CA) newOrder(w http.ResponseWriter, jws *jws) {
	if c.FailOrders.Load() {
		c.failed++
		// 403, not 5xx: the acme client retries a 5xx for its whole 5-minute
		// budget, which would make every outage test take that long.
		problem(w, http.StatusForbidden, "unauthorized", "the CA refuses new orders")
		return
	}
	var req struct {
		Identifiers []struct{ Type, Value string }
	}
	if err := json.Unmarshal(jws.payload, &req); err != nil || len(req.Identifiers) == 0 {
		problem(w, http.StatusBadRequest, "malformed", "no identifiers")
		return
	}
	o := &order{id: c.nextID(), status: "pending", account: jws.kid}
	for _, id := range req.Identifiers {
		o.domains = append(o.domains, id.Value)
		z := &authz{id: c.nextID(), status: "pending", domain: id.Value, orderID: o.id}
		for _, typ := range []string{"tls-alpn-01", "http-01"} {
			ch := &challenge{id: c.nextID(), typ: typ, token: randToken(), status: "pending", authzID: z.id}
			c.chals[ch.id] = ch
			z.chals = append(z.chals, ch.id)
		}
		c.authzs[z.id] = z
		o.authzURLs = append(o.authzURLs, c.url("/authz/"+z.id))
	}
	c.orders[o.id] = o
	w.Header().Set("Location", c.url("/order/"+o.id))
	writeJSON(w, http.StatusCreated, c.orderJSON(o))
}

func (c *CA) orderJSON(o *order) map[string]any {
	ids := make([]map[string]string, 0, len(o.domains))
	for _, d := range o.domains {
		ids = append(ids, map[string]string{"type": "dns", "value": d})
	}
	m := map[string]any{"status": o.status, "identifiers": ids, "authorizations": o.authzURLs, "finalize": c.url("/finalize/" + o.id)}
	if o.certURL != "" {
		m["certificate"] = o.certURL
	}
	return m
}

func (c *CA) authzJSON(z *authz) map[string]any {
	var chals []map[string]any
	for _, id := range z.chals {
		ch := c.chals[id]
		chals = append(chals, map[string]any{"type": ch.typ, "url": c.url("/chal/" + ch.id), "token": ch.token, "status": ch.status})
	}
	return map[string]any{"status": z.status, "identifier": map[string]string{"type": "dns", "value": z.domain}, "challenges": chals}
}

func (c *CA) getAuthz(w http.ResponseWriter, id string, jws *jws) {
	z, ok := c.authzs[id]
	if !ok {
		problem(w, http.StatusNotFound, "malformed", "no authz")
		return
	}
	if bytes.Contains(jws.payload, []byte(`"deactivated"`)) && z.status == "pending" {
		z.status = "deactivated"
	}
	writeJSON(w, http.StatusOK, c.authzJSON(z))
}

func (c *CA) getOrder(w http.ResponseWriter, id string) {
	o, ok := c.orders[id]
	if !ok {
		problem(w, http.StatusNotFound, "malformed", "no order")
		return
	}
	writeJSON(w, http.StatusOK, c.orderJSON(o))
}

// accept validates the challenge now, against the server under test.
func (c *CA) accept(w http.ResponseWriter, id, kid string) {
	ch, ok := c.chals[id]
	if !ok {
		problem(w, http.StatusNotFound, "malformed", "no challenge")
		return
	}
	z := c.authzs[ch.authzID]
	keyAuth := ch.token + "." + thumbprint(c.accounts[kid])
	var err error
	// Validation dials the server under test, which may call back into this
	// CA (it does not today); release the lock while dialling.
	c.mu.Unlock()
	switch ch.typ {
	case "tls-alpn-01":
		err = validateTLSALPN(c.TLSALPNAddr, z.domain, keyAuth)
	case "http-01":
		err = validateHTTP01(c.HTTP01Addr, z.domain, ch.token, keyAuth)
	}
	c.mu.Lock()
	o := c.orders[z.orderID]
	if err != nil {
		ch.status, z.status, o.status = "invalid", "invalid", "invalid"
	} else {
		ch.status, z.status = "valid", "valid"
		c.validated = append(c.validated, ch.typ)
		ready := true
		for _, u := range o.authzURLs {
			if c.authzs[u[strings.LastIndex(u, "/")+1:]].status != "valid" {
				ready = false
			}
		}
		if ready {
			o.status = "ready"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": ch.typ, "url": c.url("/chal/" + ch.id), "token": ch.token, "status": ch.status})
}

func (c *CA) finalize(w http.ResponseWriter, id string, jws *jws) {
	o, ok := c.orders[id]
	if !ok || o.status != "ready" {
		problem(w, http.StatusForbidden, "orderNotReady", "order is not ready")
		return
	}
	var req struct{ CSR string }
	if err := json.Unmarshal(jws.payload, &req); err != nil {
		problem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		problem(w, http.StatusBadRequest, "badCSR", err.Error())
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		problem(w, http.StatusBadRequest, "badCSR", "bad CSR")
		return
	}
	for _, n := range csr.DNSNames {
		found := false
		for _, d := range o.domains {
			found = found || d == n
		}
		if !found {
			problem(w, http.StatusBadRequest, "badCSR", "CSR name not in order: "+n)
			return
		}
	}
	life := c.CertLifetime
	if life == 0 {
		life = 90 * 24 * time.Hour
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: csr.DNSNames[0]}, DNSNames: csr.DNSNames,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(life),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leaf, err := x509.CreateCertificate(rand.Reader, tpl, c.caCert, csr.PublicKey, c.caKey)
	if err != nil {
		problem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}
	var chain bytes.Buffer
	_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: leaf})
	_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: c.caCert.Raw})
	certID := c.nextID()
	c.certs[certID] = chain.Bytes()
	c.issued = append(c.issued, Issued{Domains: csr.DNSNames, Serial: serial.String(), NotAfter: tpl.NotAfter})
	o.status, o.certURL = "valid", c.url("/cert/"+certID)
	writeJSON(w, http.StatusOK, c.orderJSON(o))
}

// idPeACMEIdentifier is the TLS-ALPN-01 certificate extension (RFC 8737).
var idPeACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

func validateTLSALPN(addr func(string) string, domain, keyAuth string) error {
	if addr == nil || addr(domain) == "" {
		return fmt.Errorf("no route to %s:443", domain)
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr(domain), &tls.Config{ // nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- RFC 8737: the challenge certificate is self-signed; its acmeIdentifier extension is checked below
		ServerName: domain, NextProtos: []string{"acme-tls/1"}, InsecureSkipVerify: true, // #nosec G402 -- the challenge certificate is self-signed by design (RFC 8737)
		MinVersion: tls.VersionTLS12, // RFC 8737 section 4: TLS 1.2 or later
	})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	st := conn.ConnectionState()
	if st.NegotiatedProtocol != "acme-tls/1" || len(st.PeerCertificates) == 0 {
		return fmt.Errorf("acme-tls/1 not negotiated")
	}
	leaf := st.PeerCertificates[0]
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != domain {
		return fmt.Errorf("challenge certificate is for %v", leaf.DNSNames)
	}
	sum := sha256.Sum256([]byte(keyAuth))
	want, _ := asn1.Marshal(sum[:])
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(idPeACMEIdentifier) && ext.Critical && bytes.Equal(ext.Value, want) {
			return nil
		}
	}
	return fmt.Errorf("challenge certificate has no matching acmeIdentifier")
}

func validateHTTP01(addr func(string) string, domain, token, keyAuth string) error {
	if addr == nil || addr(domain) == "" {
		return fmt.Errorf("no route to %s:80", domain)
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+addr(domain)+"/.well-known/acme-challenge/"+token, nil)
	if err != nil {
		return err
	}
	req.Host = domain
	cl := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	if res.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != keyAuth {
		return fmt.Errorf("http-01 answer: status %d", res.StatusCode)
	}
	return nil
}

// ---- JWS ----

type jws struct {
	protected, payloadB64, sig string
	payload                    []byte
	kid                        string
	jwk                        map[string]any
}

func parseJWS(r io.Reader) (*jws, error) {
	var raw struct{ Protected, Payload, Signature string }
	if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	ph, err := base64.RawURLEncoding.DecodeString(raw.Protected)
	if err != nil {
		return nil, err
	}
	var hdr struct {
		Kid string         `json:"kid"`
		JWK map[string]any `json:"jwk"`
	}
	if err := json.Unmarshal(ph, &hdr); err != nil {
		return nil, err
	}
	payload, err := base64.RawURLEncoding.DecodeString(raw.Payload)
	if err != nil {
		return nil, err
	}
	return &jws{protected: raw.Protected, payloadB64: raw.Payload, sig: raw.Signature, payload: payload, kid: hdr.Kid, jwk: hdr.JWK}, nil
}

// verify checks an ES256 signature with an EC P-256 JWK (autocert's default
// account key).
func (j *jws) verify(jwk map[string]any) error {
	x, errX := base64.RawURLEncoding.DecodeString(fmt.Sprint(jwk["x"]))
	y, errY := base64.RawURLEncoding.DecodeString(fmt.Sprint(jwk["y"]))
	sig, errS := base64.RawURLEncoding.DecodeString(j.sig)
	if errX != nil || errY != nil || errS != nil || jwk["kty"] != "EC" || jwk["crv"] != "P-256" || len(sig) != 64 {
		return fmt.Errorf("unsupported account key or signature")
	}
	if len(x) != 32 || len(y) != 32 {
		return fmt.Errorf("unsupported account key")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return fmt.Errorf("bad account key: %w", err)
	}
	h := crypto.SHA256.New()
	h.Write([]byte(j.protected + "." + j.payloadB64))
	if !ecdsa.Verify(pub, h.Sum(nil), new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return fmt.Errorf("bad JWS signature")
	}
	return nil
}

// thumbprint is the RFC 7638 thumbprint of an EC JWK.
func thumbprint(jwk map[string]any) string {
	s := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail, "status": status})
}
