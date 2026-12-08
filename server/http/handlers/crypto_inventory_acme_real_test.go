package handlers

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log"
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
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

type cbomACMESealer struct{ aead cipher.AEAD }

func (s cbomACMESealer) Seal(pt, aad []byte) ([]byte, error) {
	n := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(n)
	return s.aead.Seal(n, n, pt, aad), nil
}

func (s cbomACMESealer) Open(ct, aad []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(ct) < n {
		return nil, errors.New("short")
	}
	return s.aead.Open(nil, ct[:n], ct[n:], aad)
}

type cbomACMEAudit struct{}

func (cbomACMEAudit) AuditTLSACMECertificateObtained(context.Context, acmecert.Obtained) error {
	return nil
}

// TestCryptoInventory_ACMERealSource (#5245): the CBOM on a real ACME source
// (acmecert.Source on SQLite against the in-process test CA, wired as
// serveACME wires it). Before a certificate is obtained the transport asset is
// unknown with the source's reason, and serving the inventory logs nothing and
// contacts no CA; once the source holds one, the asset is the certificate the
// CA issued. The live Let's Encrypt path is pending the e2e VM.
func TestCryptoInventory_ACMERealSource(t *testing.T) {
	for _, v := range []string{acmecert.EABKeyIDEnv, acmecert.EABHMACKeyEnv, acmecert.EABKeyIDEnv + "_FILE", acmecert.EABHMACKeyEnv + "_FILE"} {
		t.Setenv(v, "")
	}
	ca := acmefake.New(t)
	f := newCryptoInvFixture(t)
	const name = "demo.keyorix.com"
	f.cfg.Server.HTTP.Host, f.cfg.Server.HTTP.Port = "127.0.0.1", "443"
	f.cfg.Server.HTTP.TLS = config.TLSConfig{Enabled: true}
	f.cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourceACME, Names: []string{name},
		ACME: config.ACMECertConfig{DirectoryURL: ca.DirectoryURL()}}

	db := sqlitetest.OpenWithDialector(t, "cbom-acme", sqlite.Open, &gorm.Config{Logger: logger.Discard})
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
		servercert.RegisterServed("HTTP", nil)
		servercert.RegisterServed("gRPC", nil)
	})
	servercert.RegisterServed("gRPC", nil)
	servercert.UseACME(src.GetCertificate)
	servercert.UseACMELeaf(src.CachedLeaf)
	_, err = servercert.ListenerCertificate(f.cfg, f.cfg.Server.HTTP, "HTTP", servercert.Events{})
	require.NoError(t, err)

	transport := func() cryptoinventory.Asset {
		t.Helper()
		w := f.get(t, "", true)
		require.Equal(t, http.StatusOK, w.Code)
		var env struct {
			Data cryptoinventory.Inventory `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
		for _, a := range env.Data.Assets {
			if a.ID == "tls.transport.http" {
				return a
			}
		}
		t.Fatalf("no tls.transport.http asset in %s", w.Body.String())
		return cryptoinventory.Asset{}
	}

	// The standard logger is process-global: a last-used coalescer timer an
	// earlier test left behind can write here, so the buffer is synchronized and
	// those unrelated lines are ignored; anything else is still a failure.
	var logs syncBuffer
	ownLogs := func() string {
		var own []string
		for l := range strings.SplitSeq(logs.String(), "\n") {
			if l != "" && !strings.Contains(l, "last-used flush") {
				own = append(own, l)
			}
		}
		return strings.Join(own, "\n")
	}
	orig := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(orig) })
	for range 3 {
		a := transport()
		require.Equal(t, "unknown", a.Algorithm)
		require.Contains(t, a.Notes, "no ACME certificate for demo.keyorix.com has been obtained from 127.0.0.1")
	}
	require.Empty(t, ownLogs(), "an ACME source without a certificate yet is a state, not a failure: no log line per read")
	require.Empty(t, ca.Issued(), "serving the inventory ordered a certificate")
	accounts, _ := ca.Registrations()
	require.Zero(t, accounts, "serving the inventory contacted the CA")

	// Obtain one over TLS-ALPN-01 on a listener serving the source.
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
	require.Len(t, issued, 1)

	logs.Reset()
	for range 3 {
		a := transport()
		require.Equal(t, "ECDSA-P256", a.Algorithm)
		require.NotNil(t, a.ExpiresAt)
		require.True(t, a.ExpiresAt.Equal(issued[0].NotAfter.Truncate(time.Second)), "expires %v, issued %v", a.ExpiresAt, issued[0].NotAfter)
		require.NotNil(t, a.Certificate)
	}
	require.Len(t, ca.Issued(), 1, "serving the inventory ordered another certificate")
	require.Empty(t, ownLogs())
}
