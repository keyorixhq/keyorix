package servercert

import (
	"crypto/tls"
	"fmt"
	"log"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/tlsreload"
	"github.com/keyorixhq/keyorix/internal/version"
)

// ListenerCertificate returns the GetCertificate hook of one TLS listener
// (inst is cfg.Server.HTTP or cfg.Server.GRPC; listener is "HTTP" or "gRPC").
//
//   - No server.certificates block (legacy): the listener's own tls.cert_file
//     and tls.key_file through tlsreload, unvalidated, exactly as before.
//   - source byo: the byo pair, checked by NewBYOReloader at start and on every
//     change (ADR-126 2.5); the listener's own cert_file/key_file are not used,
//     and a log line says so when they name other files. auto_cert on the
//     listener contradicts byo and is refused.
//
// The other sources are not wired yet (ADR-126 PR-4, PR-6, PR-11) and keep the
// legacy behaviour here. The caller handles legacy auto_cert before this.
func ListenerCertificate(cfg *config.Config, inst config.ServerInstanceConfig, listener string, ev Events) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	if cfg.Server.Certificates.Source != config.CertSourceBYO {
		r, err := tlsreload.New(inst.TLS.CertFile, inst.TLS.KeyFile)
		if err != nil {
			return nil, err
		}
		return r.GetCertificate, nil
	}
	key := "server." + strings.ToLower(listener) + ".tls"
	if inst.TLS.AutoCert {
		return nil, fmt.Errorf("%s.auto_cert is on but server.certificates.source is byo: turn auto_cert off to serve the byo certificate, or use source acme", key)
	}
	byo := cfg.Server.Certificates.BYO
	if (inst.TLS.CertFile != "" && inst.TLS.CertFile != byo.CertFile) || (inst.TLS.KeyFile != "" && inst.TLS.KeyFile != byo.KeyFile) {
		log.Printf("%s.cert_file/key_file (%s, %s) are not used: server.certificates.source is byo, so the %s listener serves %s",
			key, inst.TLS.CertFile, inst.TLS.KeyFile, listener, byo.CertFile)
	}
	r, err := NewBYOReloader(cfg.Server.Certificates, version.BuildDate, listener, ev)
	if err != nil {
		return nil, err
	}
	return r.GetCertificate, nil
}
