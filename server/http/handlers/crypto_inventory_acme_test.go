package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/cryptoinventory"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// ADR-126 2.12 / #5219: under source acme the CBOM lists the ACME certificate the
// listeners serve, and never the listeners' tls.cert_file, which acme ignores.
func TestCryptoInventoryHandler_ACMETransportCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	notAfter := time.Now().Add(60 * 24 * time.Hour).UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "keyorix.example.com"},
		DNSNames: []string{"keyorix.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	forget := func() { servercert.RegisterServed("HTTP", nil); servercert.RegisterServed("gRPC", nil) }
	forget()
	t.Cleanup(forget)
	serve := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}
	servercert.RegisterServed("HTTP", serve)

	inventoryOf := func(t *testing.T, f *cryptoInvFixture) (cryptoinventory.Inventory, string) {
		t.Helper()
		w := f.get(t, "", true)
		require.Equal(t, http.StatusOK, w.Code)
		var env struct {
			Data cryptoinventory.Inventory `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
		return env.Data, w.Body.String()
	}
	acmeFixture := func(t *testing.T) *cryptoInvFixture {
		f := newCryptoInvFixture(t)
		f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{"keyorix.example.com"}}
		return f
	}

	t.Run("the served ACME leaf is listed, tls.cert_file is not", func(t *testing.T) {
		f := acmeFixture(t)
		certFile := f.cfg.Server.HTTP.TLS.CertFile
		require.NotEmpty(t, certFile)
		inv, body := inventoryOf(t, f)
		ids := map[string]cryptoinventory.Asset{}
		for _, a := range inv.Assets {
			ids[a.ID] = a
		}
		require.Contains(t, ids, "tls.transport.http")
		assert.NotContains(t, ids, "tls.http", "the listener's cert_file is not what acme serves")
		assert.NotContains(t, ids, "tls.grpc")
		a := ids["tls.transport.http"]
		assert.Equal(t, "ECDSA-P256", a.Algorithm)
		require.NotNil(t, a.ExpiresAt)
		assert.True(t, a.ExpiresAt.Equal(notAfter), "not-after %v, want the served leaf's %v", a.ExpiresAt, notAfter)
		assert.Contains(t, a.Name, "acme")
		assert.Contains(t, a.Storage, "acme_cache")
		assert.NotContains(t, body, certFile, "tls.cert_file is not used under acme and must not be inventoried")
		assert.NotContains(t, body, f.cfg.Server.HTTP.TLS.KeyFile)
	})

	t.Run("a listener with no registered source stays in, unreadable and fail-closed", func(t *testing.T) {
		f := acmeFixture(t)
		f.cfg.Server.GRPC.Enabled = true
		inv, _ := inventoryOf(t, f)
		var grpc *cryptoinventory.Asset
		for i := range inv.Assets {
			if inv.Assets[i].ID == "tls.transport.grpc" {
				grpc = &inv.Assets[i]
			}
		}
		require.NotNil(t, grpc, "the gRPC listener's certificate is its own asset")
		assert.Equal(t, "unknown", grpc.Algorithm)
		assert.Contains(t, strings.Join(inv.Warnings, " "), "of the gRPC listener could not be inspected")
	})
}
