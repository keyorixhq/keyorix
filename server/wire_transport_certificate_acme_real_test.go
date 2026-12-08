// wire_transport_certificate_acme_real_test.go -- the transport-certificate
// control on a real ACME source (#5245): acmecert.Source on SQLite against the
// in-process test CA (acmefake), wired by serveACME as the server wires it and
// read through the listeners the server builds. No stub stands in for the
// source. The live Let's Encrypt path is pending the e2e VM.
package main

import (
	"context"
	"crypto/tls"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/acmecert/acmefake"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// TestTransportCertificate_ACMERealSource: before a certificate is obtained the
// control is Unknown with the acme reason on both listeners, and reading it
// logs no failure and orders nothing; after the source obtains one through the
// server's HTTPS listener, the control is a Pass on the certificate the CA
// issued. Reading the control never contacts the CA.
func TestTransportCertificate_ACMERealSource(t *testing.T) {
	ca := acmefake.New(t)
	src, cfg := acmeTestSource(t, ca, "443")
	forgetServedListeners(t)
	t.Cleanup(func() { servercert.UseACME(nil) })

	// The boot wiring; its background loop is stopped at once, so this test
	// decides when a certificate is ordered.
	ctx, cancel := context.WithCancel(t.Context())
	require.NoError(t, serveACME(ctx, cfg, src))
	cancel()
	httpTLS, err := createHTTPTLSConfig(cfg, servercert.Events{})
	require.NoError(t, err)
	_, err = servercert.ListenerCertificate(cfg, cfg.Server.GRPC, "gRPC", servercert.Events{})
	require.NoError(t, err)

	logs := captureACMELog(t)
	for range 3 {
		status, detail := transportVerdict(t, cfg)
		require.Equal(t, core.ControlStatusUnknown, status, detail)
		for _, l := range []string{"HTTP", "gRPC"} {
			require.Contains(t, detail, "the "+l+" listener: no ACME certificate for demo.keyorix.com has been obtained from 127.0.0.1")
		}
	}
	require.NotContains(t, logs.String(), "transport-certificate", "an ACME source without a certificate yet is a state, not a failure: no log line per read")
	require.Empty(t, ca.Issued(), "reading the control ordered a certificate")
	accounts, _ := ca.Registrations()
	require.Zero(t, accounts, "reading the control contacted the CA")

	// Obtain one through the server's own HTTPS listener config (TLS-ALPN-01).
	ln, err := tls.Listen("tcp", "127.0.0.1:0", httpTLS)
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
		status, detail := transportVerdict(t, cfg)
		require.Equal(t, core.ControlStatusPass, status, detail)
		require.Contains(t, detail, "the HTTP listener: certificate source acme, ECDSA-P256, expires "+issued[0].NotAfter.UTC().Format("2006-01-02"))
		require.Contains(t, detail, "the gRPC listener: certificate source acme")
	}
	require.Len(t, ca.Issued(), 1, "reading the control ordered another certificate")
	require.NotContains(t, logs.String(), "transport-certificate")
}
