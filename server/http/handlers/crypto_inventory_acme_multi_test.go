package handlers

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/acmecert"
	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/cryptoinventory"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// wireACMEReaders registers the source's read-only readers the way serveACME
// does (server/boot_acme.go).
func wireACMEReaders(src *acmecert.Source) {
	servercert.UseACME(src.GetCertificate)
	servercert.UseACMELeaf(src.CachedLeaf)
	servercert.UseACMELeaves(src.CachedLeaves)
}

// TestCryptoInventory_ACMEMultiDomainRealSource: with several acme names the
// CBOM lists the certificate of every served name, not only the one that
// expires first. A real acmecert.Source on SQLite against the in-process test
// CA, two names, wired as serveACME wires it. A name with no certificate yet
// stays visible as an unknown entry beside the one that has one.
func TestCryptoInventory_ACMEMultiDomainRealSource(t *testing.T) {
	for _, v := range []string{acmecert.EABKeyIDEnv, acmecert.EABHMACKeyEnv, acmecert.EABKeyIDEnv + "_FILE", acmecert.EABHMACKeyEnv + "_FILE"} {
		t.Setenv(v, "")
	}
	ca := acmefake.New(t)
	f := newCryptoInvFixture(t)
	const first, second = "demo.keyorix.com", "api.keyorix.com"
	f.cfg.Server.HTTP.Host, f.cfg.Server.HTTP.Port = "127.0.0.1", "443"
	f.cfg.Server.HTTP.TLS = config.TLSConfig{Enabled: true}
	f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{first, second},
		ACME: config.ACMECertConfig{DirectoryURL: ca.DirectoryURL()}}

	db := sqlitetest.OpenWithDialector(t, "cbom-acme-multi", sqlite.Open, &gorm.Config{Logger: logger.Discard})
	require.NoError(t, db.AutoMigrate(&models.ACMECacheEntry{}))
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	b, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(b)
	require.NoError(t, err)
	src, err := acmecert.New(f.cfg, acmecert.Deps{DB: db, Sealer: cbomACMESealer{aead}, Audit: cbomACMEAudit{}, Replica: "test", HTTPClient: ca.HTTPClient()})
	require.NoError(t, err)

	t.Cleanup(func() {
		servercert.UseACME(nil)
		servercert.UseACMELeaf(nil)
		servercert.UseACMELeaves(nil)
		servercert.RegisterServed("HTTP", nil)
		servercert.RegisterServed("gRPC", nil)
	})
	servercert.RegisterServed("gRPC", nil)
	wireACMEReaders(src)
	_, err = servercert.ListenerCertificate(f.cfg, f.cfg.Server.HTTP, "HTTP", servercert.Events{})
	require.NoError(t, err)

	transport := func() []cryptoinventory.Asset {
		t.Helper()
		w := f.get(t, "", true)
		require.Equal(t, http.StatusOK, w.Code)
		var env struct {
			Data cryptoinventory.Inventory `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
		var out []cryptoinventory.Asset
		for _, a := range env.Data.Assets {
			if strings.HasPrefix(a.ID, "tls.transport.http") {
				out = append(out, a)
			}
		}
		return out
	}

	// Nothing obtained yet: both names are listed, each unknown with its own reason.
	none := transport()
	require.Len(t, none, 2)
	for _, a := range none {
		require.Equal(t, "unknown", a.Algorithm)
		n := first
		if strings.HasSuffix(a.ID, second) {
			n = second
		}
		require.Contains(t, a.Notes, "no ACME certificate for "+n+" has been obtained")
	}
	require.Empty(t, ca.Issued(), "serving the inventory ordered a certificate")

	// Obtain both certificates over TLS-ALPN-01 on a listener serving the source.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: src.GetCertificate, NextProtos: src.NextProtos(), MinVersion: tls.VersionTLS12})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	ca.TLSALPNAddr = func(string) string { return ln.Addr().String() }
	require.True(t, src.Check(context.Background()), "no certificate was obtained from the test CA")
	issued := ca.Issued()
	require.Len(t, issued, 2)

	assets := transport()
	require.Len(t, assets, 2, "one transport entry per served name, got %d", len(assets))
	byName := map[string]cryptoinventory.Asset{}
	for _, a := range assets {
		require.Equal(t, "ECDSA-P256", a.Algorithm)
		require.NotNil(t, a.ExpiresAt)
		require.NotNil(t, a.Certificate)
		for _, n := range []string{first, second} {
			if strings.Contains(a.ID, n) && strings.Contains(a.Name, n) {
				byName[n] = a
			}
		}
	}
	require.Len(t, byName, 2, "each entry names the served name it describes: %+v", assets)
	for _, c := range issued {
		require.Len(t, c.Domains, 1)
		a := byName[c.Domains[0]]
		require.True(t, a.ExpiresAt.Equal(c.NotAfter.Truncate(time.Second)), "%s expires %v, issued %v", c.Domains[0], a.ExpiresAt, c.NotAfter)
	}
	require.Len(t, ca.Issued(), 2, "serving the inventory ordered a certificate")
}
