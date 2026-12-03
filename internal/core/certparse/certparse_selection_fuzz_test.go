package certparse

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"
)

// FuzzParseLeafCertificateSelection asserts WHICH certificate ParseLeafCertificate returns,
// not just that it does not panic (FuzzParseLeafCertificate). The expiry monitor keys off the
// returned leaf, so a wrong pick silently hides a short-lived certificate behind a long-lived
// one. The fuzz bytes build a chain: 1..8 blocks, each a real certificate (CA or end-entity,
// fuzzed NotAfter), an unparseable CERTIFICATE block, or a non-CERTIFICATE block. The
// expectation is computed here from the generated list, not from SelectLeafCertificate:
//
//   - the result is one of the generated certificates (never a garbage block);
//   - if any end-entity certificate was generated, the result is an end-entity one with the
//     soonest NotAfter among them (a CA that expires sooner must not win);
//   - otherwise it is the soonest-expiring CA;
//   - a chain with no real certificate is an error;
//   - the answer does not depend on the order of the blocks (forward and reversed are tried).
//
// Always fewer than MaxCertBlocks blocks, so the attempt bound never truncates the chain.
var selKey = sync.OnceValues(func() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
})

type selCert struct {
	der      []byte
	isCA     bool
	notAfter time.Time
}

func FuzzParseLeafCertificateSelection(f *testing.F) {
	// data[0]: block count; then per block: kind (%4: 0 end-entity, 1 CA, 2 garbage
	// CERTIFICATE, 3 private-key block), hours until NotAfter.
	f.Add([]byte{2, 1, 200, 0, 10})
	f.Add([]byte{2, 0, 10, 1, 200})
	f.Add([]byte{3, 2, 0, 1, 50, 0, 20})
	f.Add([]byte{2, 1, 5, 1, 9})
	f.Add([]byte{3, 0, 90, 0, 30, 0, 60})
	f.Add([]byte{3, 3, 0, 0, 40, 1, 2})
	f.Add([]byte{1, 2, 0})
	f.Add([]byte{4, 0, 7, 1, 3, 0, 7, 1, 3})
	f.Add([]byte{3, 1, 1, 2, 0, 0, 100})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 1 {
			return
		}
		key, err := selKey()
		if err != nil {
			t.Fatal(err)
		}
		n := int(data[0]%8) + 1
		data = data[1:]
		base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
		var certs []selCert
		var blocks [][]byte
		serial := int64(1)
		for i := 0; i < n && len(data) >= 2; i++ {
			kind, hours := data[0]%4, int(data[1])
			data = data[2:]
			switch kind {
			case 2:
				blocks = append(blocks, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")}))
			case 3:
				blocks = append(blocks, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")}))
			default:
				isCA := kind == 1
				na := base.Add(time.Duration(hours) * time.Hour)
				tpl := &x509.Certificate{
					SerialNumber:          big.NewInt(serial),
					Subject:               pkix.Name{CommonName: "sel"},
					NotBefore:             base.Add(-time.Hour),
					NotAfter:              na,
					BasicConstraintsValid: true,
					IsCA:                  isCA,
				}
				serial++
				der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
				if err != nil {
					t.Fatalf("create certificate: %v", err)
				}
				certs = append(certs, selCert{der: der, isCA: isCA, notAfter: na})
				blocks = append(blocks, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			}
		}
		if len(blocks) == 0 {
			return
		}
		join := func(order []int) []byte {
			var out []byte
			for _, i := range order {
				out = append(out, blocks[i]...)
			}
			return out
		}
		fwd := make([]int, len(blocks))
		rev := make([]int, len(blocks))
		for i := range blocks {
			fwd[i] = i
			rev[len(blocks)-1-i] = i
		}

		var want *selCert
		for i := range certs {
			c := &certs[i]
			if want == nil || (want.isCA && !c.isCA) || (want.isCA == c.isCA && c.notAfter.Before(want.notAfter)) {
				want = c
			}
		}
		for pass, order := range [][]int{fwd, rev} {
			got, err := ParseLeafCertificate(join(order))
			if want == nil {
				if err == nil {
					t.Fatalf("pass %d: no real certificate was generated but ParseLeafCertificate returned one", pass)
				}
				continue
			}
			if err != nil {
				t.Fatalf("pass %d: ParseLeafCertificate failed with %d valid certificates: %v", pass, len(certs), err)
			}
			if got.IsCA != want.isCA || !got.NotAfter.Equal(want.notAfter) {
				t.Fatalf("pass %d: SELECTION: got IsCA=%v NotAfter=%v, want IsCA=%v NotAfter=%v (soonest-expiring end-entity wins; CAs only if there is none)",
					pass, got.IsCA, got.NotAfter, want.isCA, want.notAfter)
			}
			found := false
			for _, c := range certs {
				if string(c.der) == string(got.Raw) {
					found = true
				}
			}
			if !found {
				t.Fatalf("pass %d: SELECTION: the returned certificate is not one of the generated ones", pass)
			}
		}
	})
}
