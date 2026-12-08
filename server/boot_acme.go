package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/keyorixhq/keyorix/internal/acmecert"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/servercert"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
)

// acmeHTTP01Port is the port of the HTTP-01 helper: the CA validates HTTP-01
// on port 80 (RFC 8555 8.3). A variable so a test can use a free port.
var acmeHTTP01Port = "80"

// acmeHTTPClient talks to the ACME directory; nil is the default client.
// Tests point it at the in-process fake CA.
var acmeHTTPClient *http.Client

// startACME builds the server.certificates.source acme certificate source
// (ADR-126 2.6, PR-11), registers it for both listeners, starts the HTTP-01
// helper when the HTTPS listener is not on 443, logs which challenge is
// active, and obtains the certificates in the background once the HTTPS
// listener answers. A failure to build the source or bind the helper ends the
// boot: without them no certificate can ever be obtained, and there is no
// fallback certificate. A no-op for every other source.
func startACME(ctx context.Context, cfg *config.Config, coreService *core.KeyorixCore, encSvc *encryption.Service) {
	if cfg.Server.Certificates.Source != config.CertSourceACME {
		return
	}
	if err := runACME(ctx, cfg, acmeAuditor{coreService}, encSvc); err != nil {
		bootFatal(operatorFix(fmt.Errorf("ACME: %w", err)))
	}
}

func runACME(ctx context.Context, cfg *config.Config, audit acmecert.Auditor, encSvc *encryption.Service) error {
	if encSvc == nil {
		return errors.New("source acme keeps its account and certificate keys encrypted in the database and needs encryption enabled (storage.encryption.enabled: true)")
	}
	db, err := appstorage.OpenGormDB(cfg)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		closeGormDB(db)
	}()
	replica, _ := os.Hostname()
	src, err := acmecert.New(cfg, acmecert.Deps{
		DB: db, Sealer: privateca.ServiceSealer{Svc: encSvc}, Audit: audit, Replica: replica, HTTPClient: acmeHTTPClient,
	})
	if err != nil {
		return err
	}
	return serveACME(ctx, cfg, src)
}

// serveACME registers src for the listeners, starts the HTTP-01 helper when
// it is the active challenge, logs the challenge line and starts the
// obtain/renew loop. Split from runACME so a test can drive it with a source
// built against the fake CA.
func serveACME(ctx context.Context, cfg *config.Config, src *acmecert.Source) error {
	servercert.UseACME(src.GetCertificate)
	// The reports read the cached certificate, never through GetCertificate
	// (which needs a client's name and may order one).
	servercert.UseACMELeaf(src.CachedLeaf)
	servercert.UseACMELeaves(src.CachedLeaves)
	helperAddr := ""
	if src.Challenge() == acmecert.ChallengeHTTP01 {
		// Same host as the HTTPS listener, port 80, through bindListener (the
		// one place package main opens a TCP listener).
		helperInst := cfg.Server.HTTP
		helperInst.Port = acmeHTTP01Port
		helperAddr = helperInst.ListenAddr()
		ln, err := bindListener(helperInst)
		if err != nil {
			return fmt.Errorf("the HTTP-01 helper cannot listen on %s (%v): the ACME CA validates HTTP-01 on port 80, so give the server that port "+
				"(for example CAP_NET_BIND_SERVICE), or set server.http.port to 443 to use TLS-ALPN-01 on the HTTPS listener", helperAddr, err)
		}
		helper := &http.Server{Handler: src.HTTPHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
		go func() {
			if err := helper.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("ACME: the HTTP-01 helper on %s stopped: %v", helperAddr, err)
			}
		}()
		go func() {
			<-ctx.Done()
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = helper.Shutdown(sctx)
		}()
	}
	log.Print(src.ChallengeLine(helperAddr))
	go src.Run(ctx, func(ctx context.Context) error { return waitListening(ctx, cfg.Server.HTTP, time.Minute) })
	return nil
}

// waitListening returns once inst's listener accepts a TCP connection (the
// CA can then validate TLS-ALPN-01 against it), or after limit.
func waitListening(ctx context.Context, inst config.ServerInstanceConfig, limit time.Duration) error {
	host := inst.BindHost()
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
		if ip.To4() == nil {
			host = "::1"
		}
	}
	addr := net.JoinHostPort(host, inst.Port)
	deadline := time.Now().Add(limit)
	for {
		d := net.Dialer{Timeout: time.Second}
		if c, err := d.DialContext(ctx, "tcp", addr); err == nil {
			_ = c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("nothing answers on %s after %s", addr, limit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// acmeAuditor adapts the core's audit method to acmecert.Auditor.
type acmeAuditor struct{ c *core.KeyorixCore }

func (a acmeAuditor) AuditTLSACMECertificateObtained(ctx context.Context, e acmecert.Obtained) error {
	return a.c.AuditTLSACMECertificateObtained(ctx, e.Domains, e.Serial, e.Fingerprint, e.NotAfter, e.DirectoryHost, e.Replica)
}
