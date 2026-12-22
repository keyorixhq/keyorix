//go:build ignore

// chains.go -- helper of scripts/tls-matrix/run.sh (ADR-126 section 3 verifier matrix).
//
// It builds the certificate chains the matrix needs that a healthy server never
// presents, from the SAME templates the product uses (internal/localca), and
// serves them on loopback so every verifier sees them as a TLS server would:
//
//	layout A (as shipped): root (name constraints, MaxPathLen 1) -> issuer (the same
//	                       constraints, MaxPathLen 0) -> leaf
//	layout B (root-only):  root (name constraints) -> issuer WITHOUT constraints -> leaf
//
// per layout: control (a leaf for the configured names: must verify), outside (a leaf
// for a DNS name outside the constraints: must not), outside-ip (a leaf for an IP
// outside the permitted ranges: must not), extra (a leaf under an unconstrained
// intermediate that the issuer key signed: must not). Plus unknown (a chain from an
// unrelated CA with the same names). The keys are throwaway test keys written into
// the output directory; this file never touches a real server's CA or database.
//
// Usage (run.sh builds it to a binary):
//
//	tlsmatrix gen <outdir> <dns-name> <ip-name>
//	tlsmatrix serve <outdir> <baseport>          serves every scenario until killed
//	tlsmatrix goverify <trust.pem> <addr> <servername>
//	tlsmatrix fetch <addr> <servername> <outdir>  writes the presented chain, no verification
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/localca"
)

const (
	otherName = "other.example.com"
	otherIP   = "198.51.100.7" // TEST-NET-2: outside the matrix's permitted IP range
)

type scenario struct {
	id, layout, kind, expect, host string
	chain                          [][]byte // leaf first, root not included
	root                           []byte
	key                            *ecdsa.PrivateKey
}

func main() {
	if len(os.Args) < 2 {
		die("usage: tlsmatrix gen|serve|goverify|fetch ...")
	}
	switch os.Args[1] {
	case "gen":
		need(5)
		gen(os.Args[2], os.Args[3], os.Args[4])
	case "serve":
		need(4)
		port, err := strconv.Atoi(os.Args[3])
		check(err)
		serve(os.Args[2], port)
	case "goverify":
		need(5)
		goverify(os.Args[2], os.Args[3], os.Args[4])
	case "fetch":
		need(5)
		fetch(os.Args[2], os.Args[3], os.Args[4])
	default:
		die("unknown command " + os.Args[1])
	}
}

func need(n int) {
	if len(os.Args) != n {
		die("wrong number of arguments")
	}
}

func die(msg string) { fmt.Fprintln(os.Stderr, "tlsmatrix:", msg); os.Exit(2) }

func check(err error) {
	if err != nil {
		die(err.Error())
	}
}

func key() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	return k
}

func sign(t, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) ([]byte, *x509.Certificate) {
	der, err := x509.CreateCertificate(rand.Reader, t, parent, pub, signer)
	check(err)
	c, err := x509.ParseCertificate(der)
	check(err)
	return der, c
}

type ca struct {
	rootDER, issuerDER []byte
	issuer             *x509.Certificate
	issuerKey          *ecdsa.PrivateKey
}

// newCA builds root -> issuer for names; unconstrainedIssuer drops the issuer's name
// constraints (layout B), everything else is the product's template.
func newCA(names []string, unconstrainedIssuer bool) ca {
	now := time.Now()
	rt, err := localca.RootTemplate(names, now, 0)
	check(err)
	rk := key()
	rootDER, root := sign(rt, rt, &rk.PublicKey, rk)
	it, err := localca.IssuerTemplate(names, now, 0)
	check(err)
	if unconstrainedIssuer {
		it.PermittedDNSDomains, it.PermittedIPRanges, it.PermittedDNSDomainsCritical = nil, nil, false
	}
	ik := key()
	issuerDER, issuer := sign(it, root, &ik.PublicKey, rk)
	return ca{rootDER, issuerDER, issuer, ik}
}

func (c ca) leaf(names []string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, *ecdsa.PrivateKey) {
	t, err := localca.LeafTemplate(names, time.Now(), 0)
	check(err)
	k := key()
	der, _ := sign(t, parent, &k.PublicKey, parentKey)
	return der, k
}

// extraIntermediate is what a holder of the issuer key could mint: a CA certificate
// without name constraints. MaxPathLen 0 on the issuer must make every verifier refuse
// anything below it.
func (c ca) extraIntermediate() ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
	k := key()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	check(err)
	t := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Matrix extra intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour * 30),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, c2 := sign(t, c.issuer, &k.PublicKey, c.issuerKey)
	return der, c2, k
}

func gen(out, dns, ip string) {
	names := []string{dns, ip}
	var sc []scenario
	for _, layout := range []string{"A", "B"} {
		c := newCA(names, layout == "B")
		ld, lk := c.leaf(names, c.issuer, c.issuerKey)
		sc = append(sc, scenario{layout + "-control", layout, "control", "accept", dns, [][]byte{ld, c.issuerDER}, c.rootDER, lk})
		od, ok := c.leaf([]string{otherName}, c.issuer, c.issuerKey)
		sc = append(sc, scenario{layout + "-outside", layout, "outside", "reject", otherName, [][]byte{od, c.issuerDER}, c.rootDER, ok})
		// an IP outside the permitted ranges: only the iPAddress constraint can stop it
		// (the leaf also carries the loopback SANs, which are inside the constraints)
		oid, oik := c.leaf([]string{otherIP}, c.issuer, c.issuerKey)
		sc = append(sc, scenario{layout + "-outside-ip", layout, "outside-ip", "reject", otherIP, [][]byte{oid, c.issuerDER}, c.rootDER, oik})
		exDER, ex, exKey := c.extraIntermediate()
		xd, xk := c.leaf(names, ex, exKey)
		sc = append(sc, scenario{layout + "-extra", layout, "extra", "reject", dns, [][]byte{xd, exDER, c.issuerDER}, c.rootDER, xk})
		if layout == "A" {
			// the unknown CA: same names, unrelated root; verified against layout A's root.
			u := newCA(names, false)
			ud, uk := u.leaf(names, u.issuer, u.issuerKey)
			sc = append(sc, scenario{"A-unknown", layout, "unknown", "reject", dns, [][]byte{ud, u.issuerDER}, c.rootDER, uk})
			writePEM(filepath.Join(out, "unknown-root.pem"), u.rootDER)
		}
	}
	mf, err := os.Create(filepath.Join(out, "manifest.tsv"))
	check(err)
	defer mf.Close()
	for i, s := range sc {
		d := filepath.Join(out, s.id)
		check(os.MkdirAll(d, 0o700))
		for j, der := range s.chain {
			writePEM(filepath.Join(d, fmt.Sprintf("c%d.pem", j)), der)
		}
		writePEM(filepath.Join(d, "root.pem"), s.root)
		kb, err := x509.MarshalPKCS8PrivateKey(s.key)
		check(err)
		check(os.WriteFile(filepath.Join(d, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))
		fmt.Fprintf(mf, "%s\t%d\t%s\t%s\t%s\t%s\n", s.id, i, s.layout, s.kind, s.expect, s.host)
	}
}

func writePEM(path string, der []byte) {
	check(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
}

func readPEM(path string) []byte {
	b, err := os.ReadFile(path)
	check(err)
	blk, _ := pem.Decode(b)
	if blk == nil {
		die("no PEM in " + path)
	}
	return blk.Bytes
}

func serve(dir string, base int) {
	f, err := os.Open(filepath.Join(dir, "manifest.tsv"))
	check(err)
	defer f.Close()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), "\t")
		idx, _ := strconv.Atoi(p[1])
		d := filepath.Join(dir, p[0])
		var chain [][]byte
		for j := 0; ; j++ {
			b, err := os.ReadFile(filepath.Join(d, fmt.Sprintf("c%d.pem", j)))
			if err != nil {
				break
			}
			blk, _ := pem.Decode(b)
			chain = append(chain, blk.Bytes)
		}
		chain = append(chain, readPEM(filepath.Join(d, "root.pem")))
		kb, err := os.ReadFile(filepath.Join(d, "key.pem"))
		check(err)
		blk, _ := pem.Decode(kb)
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		check(err)
		cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: k}}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+idx))
		check(err)
		go func() { _ = (&http.Server{Handler: h, TLSConfig: cfg}).ServeTLS(ln, "", "") }()
		fmt.Printf("%s\t%d\n", p[0], base+idx)
	}
	check(sc.Err())
	select {}
}

func goverify(trust, addr, name string) {
	pool := x509.NewCertPool()
	b, err := os.ReadFile(trust)
	check(err)
	pool.AppendCertsFromPEM(b)
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12})
	if err != nil {
		fmt.Println("reject:", err)
		os.Exit(1)
	}
	_ = c.Close()
	fmt.Println("accept")
}

func fetch(addr, name, out string) {
	check(os.MkdirAll(out, 0o700))
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: name, MinVersion: tls.VersionTLS12}) //nolint:gosec // collects the presented chain only; every verdict comes from a verifier // nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification
	check(err)
	defer c.Close()
	n := 0
	for _, cert := range c.ConnectionState().PeerCertificates {
		if cert.IsCA && cert.CheckSignatureFrom(cert) == nil && string(cert.RawSubject) == string(cert.RawIssuer) {
			continue // the root: the trust anchor comes from `admin tls status --ca-pem`, not from the wire
		}
		writePEM(filepath.Join(out, fmt.Sprintf("c%d.pem", n)), cert.Raw)
		n++
	}
	fmt.Println(n)
}
