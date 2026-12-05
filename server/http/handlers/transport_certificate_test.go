package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/cryptoinventory"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// ADR-126 2.12 / #5080 through the API: GET /compliance/controls carries the
// transport-certificate control with the verdict the server's observer reports.
func TestComplianceControlsHandler_TransportCertificate(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&models.User{}, &models.Role{}, &models.UserRole{}, &models.Project{},
		&models.Environment{}, &models.SecretNode{}, &models.RotationPolicy{},
		&models.AuditEvent{}, &models.AnomalyAlert{}, &models.LegalHold{},
		&models.SoDPolicy{}, &models.AccessReviewCampaign{}, &models.AccessReviewItem{},
		&models.BreakGlassActivation{}, &models.AccessRequest{}, &models.RiskException{},
	))
	coreSvc := core.NewKeyorixCore(store.NewLocalStorage(db))
	h := NewDashboardHandler(coreSvc)

	controlOf := func(t *testing.T) (status, detail string) {
		t.Helper()
		req := withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/compliance/controls", nil))
		w := httptest.NewRecorder()
		h.GetComplianceControls(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		var env struct {
			Data struct {
				Controls []struct {
					ID, Name, Area, Status, Detail string
				} `json:"controls"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
		for _, c := range env.Data.Controls {
			if c.ID == "transport-certificate" {
				assert.Equal(t, "Cryptography", c.Area)
				return c.Status, c.Detail
			}
		}
		t.Fatal("the matrix has no transport-certificate control")
		return "", ""
	}

	t.Run("a server without a reader says unknown, not pass", func(t *testing.T) {
		status, detail := controlOf(t)
		assert.Equal(t, "unknown", status)
		assert.Contains(t, detail, "observed only inside the running server")
	})

	t.Run("upgrade grace period: a deviation with the end, not a pass", func(t *testing.T) {
		coreSvc.SetTransportCertificateObserver(func() core.TransportCertificateObservation {
			return core.TransportCertificateObservation{
				CleartextListeners:        []string{"the HTTP listener on 0.0.0.0"},
				CleartextGraceEndsRelease: "v0.100.0",
			}
		})
		status, detail := controlOf(t)
		assert.Equal(t, "gap", status)
		assert.Contains(t, detail, "DEVIATION")
		assert.Contains(t, detail, "v0.100.0")
	})

	t.Run("after the grace period: a plain gap", func(t *testing.T) {
		coreSvc.SetTransportCertificateObserver(func() core.TransportCertificateObservation {
			return core.TransportCertificateObservation{CleartextListeners: []string{"the HTTP listener on 0.0.0.0"}}
		})
		status, detail := controlOf(t)
		assert.Equal(t, "gap", status)
		assert.NotContains(t, detail, "DEVIATION")
	})

	t.Run("a healthy private-ca leaf passes", func(t *testing.T) {
		now := time.Now()
		coreSvc.SetTransportCertificateObserver(func() core.TransportCertificateObservation {
			return core.TransportCertificateObservation{Source: "private-ca", TLSEnabled: true, Listeners: []core.TransportListenerCertificate{{Listener: "HTTP", Certificate: &core.TransportCertificate{
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(80 * 24 * time.Hour), KeyAlgorithm: "ECDSA-P256", KeySizeBits: 256, NamesChecked: true,
			}}}}
		})
		status, detail := controlOf(t)
		assert.Equal(t, "pass", status, detail)
	})

	t.Run("a healthy HTTP leaf beside an expired gRPC leaf is a gap", func(t *testing.T) {
		now := time.Now()
		leaf := func(left time.Duration) *core.TransportCertificate {
			return &core.TransportCertificate{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(left), KeyAlgorithm: "ECDSA-P256", KeySizeBits: 256}
		}
		coreSvc.SetTransportCertificateObserver(func() core.TransportCertificateObservation {
			return core.TransportCertificateObservation{TLSEnabled: true, Listeners: []core.TransportListenerCertificate{
				{Listener: "HTTP", Certificate: leaf(90 * 24 * time.Hour)}, {Listener: "gRPC", Certificate: leaf(-time.Hour)},
			}}
		})
		status, detail := controlOf(t)
		assert.Equal(t, "gap", status, detail)
		assert.Contains(t, detail, "gRPC listener")
	})

	t.Run("the CSV export carries the row too", func(t *testing.T) {
		req := withUserCtx(httptest.NewRequest(http.MethodGet, "/api/v1/compliance/controls.csv", nil))
		w := httptest.NewRecorder()
		h.ExportComplianceControlsCSV(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "transport-certificate")
	})
}

// The CBOM entry for the transport certificate comes from the live source for
// private-ca and byo, replaces the listeners' file entries, and holds no secret.
func TestCryptoInventoryHandler_TransportCertificateFromLiveSource(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	notAfter := time.Now().Add(75 * 24 * time.Hour).UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "keyorix.lab.example"},
		DNSNames: []string{"keyorix.lab.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	forget := func() { servercert.RegisterServed("HTTP", nil); servercert.RegisterServed("gRPC", nil) }
	forget()
	t.Cleanup(forget)
	servercert.RegisterServed("HTTP", func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	})

	inventoryOf := func(t *testing.T, f *cryptoInvFixture) cryptoinventory.Inventory {
		t.Helper()
		w := f.get(t, "", true)
		require.Equal(t, http.StatusOK, w.Code)
		var env struct {
			Data cryptoinventory.Inventory `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
		return env.Data
	}
	byID := func(inv cryptoinventory.Inventory) map[string]cryptoinventory.Asset {
		m := map[string]cryptoinventory.Asset{}
		for _, a := range inv.Assets {
			m[a.ID] = a
		}
		return m
	}

	t.Run("private-ca: one live entry, no file entries", func(t *testing.T) {
		f := newCryptoInvFixture(t)
		f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"keyorix.lab.example"}}
		assets := byID(inventoryOf(t, f))
		require.Contains(t, assets, "tls.transport.http")
		assert.NotContains(t, assets, "tls.http", "the listener's cert_file is not what private-ca serves")
		a := assets["tls.transport.http"]
		assert.Equal(t, "ECDSA-P256", a.Algorithm)
		assert.Equal(t, 256, a.KeySizeBits)
		require.NotNil(t, a.ExpiresAt)
		assert.True(t, a.ExpiresAt.Equal(notAfter), "not-after %v, want the served leaf's %v", a.ExpiresAt, notAfter)
		assert.True(t, a.Risk.QuantumVulnerable)
	})

	t.Run("private-ca, both listeners on: one live entry each, gRPC never dropped", func(t *testing.T) {
		f := newCryptoInvFixture(t)
		f.cfg.Server.GRPC.Enabled = true
		f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"keyorix.lab.example"}}
		inv := inventoryOf(t, f)
		assets := byID(inv)
		require.Contains(t, assets, "tls.transport.http")
		require.Contains(t, assets, "tls.transport.grpc", "the gRPC listener's certificate is its own asset")
		assert.Equal(t, "ECDSA-P256", assets["tls.transport.http"].Algorithm)
		// gRPC registered no hook here: it stays in, unreadable and fail-closed.
		assert.Equal(t, "unknown", assets["tls.transport.grpc"].Algorithm)
		assert.Contains(t, strings.Join(inv.Warnings, " "), "of the gRPC listener could not be inspected")

		servercert.RegisterServed("gRPC", func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
		})
		t.Cleanup(func() { servercert.RegisterServed("gRPC", nil) })
		assets = byID(inventoryOf(t, f))
		assert.Equal(t, "ECDSA-P256", assets["tls.transport.grpc"].Algorithm)
	})

	t.Run("byo: the byo pair's locations, not the listener files", func(t *testing.T) {
		f := newCryptoInvFixture(t)
		f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceBYO, Names: []string{"keyorix.lab.example"},
			BYO: config.BYOCertConfig{CertFile: "certs/server.crt", KeyFile: "certs/server.key"}}
		assets := byID(inventoryOf(t, f))
		require.Contains(t, assets, "tls.transport.http")
		assert.NotContains(t, assets, "tls.http")
		assert.Contains(t, assets["tls.transport.http"].Storage, "certs/server.crt")
	})

	t.Run("legacy keeps its per-listener entry", func(t *testing.T) {
		f := newCryptoInvFixture(t)
		assets := byID(inventoryOf(t, f))
		assert.Contains(t, assets, "tls.http")
		for id := range assets {
			assert.NotContains(t, id, "tls.transport")
		}
	})

	t.Run("a private-ca source that cannot be read stays in, with a warning", func(t *testing.T) {
		forget()
		f := newCryptoInvFixture(t)
		f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"keyorix.lab.example"}}
		inv := inventoryOf(t, f)
		a := byID(inv)["tls.transport.http"]
		assert.Equal(t, "unknown", a.Algorithm)
		assert.Contains(t, strings.Join(inv.Warnings, " "), "transport certificate")
	})

	t.Run("no key material in either format", func(t *testing.T) {
		servercert.RegisterServed("HTTP", func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
		})
		f := newCryptoInvFixture(t)
		f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"keyorix.lab.example"}}
		for _, q := range []string{"", "?format=cbom"} {
			w := f.get(t, q, true)
			require.Equal(t, http.StatusOK, w.Code)
			body := w.Body.String()
			assert.NotContains(t, body, "PRIVATE KEY", q)
			assert.NotContains(t, body, string(keyDER), q)
			assert.NotContains(t, body, base64.StdEncoding.EncodeToString(keyDER), q)
			assert.NotContains(t, strings.ToLower(body), hex.EncodeToString(keyDER), q)
			assert.NotContains(t, strings.ToLower(body), "fingerprint", q)
		}
	})
}
