package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/securefiles"
	"github.com/keyorixhq/keyorix/internal/servercert"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/version"
)

// startPrivateCA opens (on the first start: creates) the private CA of
// server.certificates.source private-ca, registers its renewing certificate
// source for both listeners, prints the banner and starts the renewal ticker
// (ADR-126 2.3). Any failure ends the boot: there is no fallback certificate.
// A no-op for every other source.
func startPrivateCA(ctx context.Context, cfg *config.Config, coreService *core.KeyorixCore, encSvc *encryption.Service) {
	if cfg.Server.Certificates.Source != config.CertSourcePrivateCA {
		return
	}
	opened, err := openPrivateCA(ctx, cfg, coreService, encSvc)
	if err != nil {
		bootFatal(operatorFix(fmt.Errorf("private CA: %w", err)))
	}
	servercert.UsePrivateCA(opened.Source.GetCertificate)
	if f := cfg.Server.Certificates.PrivateCA.ExportCAFile; f != "" {
		if err := writePublicCA(f, opened.RootDER); err != nil {
			bootFatal(operatorFix(fmt.Errorf("private CA: server.certificates.private_ca.export_ca_file: %w", err)))
		}
	}
	st := opened.Status
	if cfg.Server.HTTP.Enabled {
		st.ServerURL = privateca.ServerURL(st.Names, cfg.Server.HTTP.Port)
	}
	var b bytes.Buffer
	privateca.WriteBanner(&b, st, opened.Created)
	fmt.Print(b.String())
	log.Printf("private CA in use: fingerprint %s, names %s, root key %s", st.RootFingerprint, strings.Join(st.Names, ", "), st.RootKeyMode)
	go opened.Source.Run(ctx, privateca.RenewCheckInterval)
}

type openedPrivateCA struct {
	*privateca.Opened
	RootDER []byte
}

func openPrivateCA(ctx context.Context, cfg *config.Config, coreService *core.KeyorixCore, encSvc *encryption.Service) (*openedPrivateCA, error) {
	db, err := appstorage.OpenGormDB(cfg)
	if err != nil {
		return nil, err
	}
	defer closeGormDB(db)
	store := &privateca.GormStore{DB: db, Cfg: cfg}
	var sealer localca.Sealer
	if encSvc != nil {
		sealer = privateca.ServiceSealer{Svc: encSvc}
	}
	replica, _ := os.Hostname()
	opened, err := privateca.Open(ctx, cfg, privateca.Deps{
		Store: store, Sealer: sealer, Audit: privateCAAuditor{coreService},
		BuildDate: version.BuildDate, Replica: replica, DataDirs: serverDataDirs(cfg),
	})
	if err != nil {
		return nil, err
	}
	rec, err := store.Load(ctx, privateca.ActiveID)
	if err != nil || rec == nil {
		return nil, fmt.Errorf("the private CA row could not be read back: %w", err)
	}
	return &openedPrivateCA{Opened: opened, RootDER: rec.RootCertDER}, nil
}

// serverDataDirs are the directories the root-key export may not be written
// into: the config file's, the SQLite database's and the key files'.
func serverDataDirs(cfg *config.Config) []string {
	dirs := []string{filepath.Dir(config.ResolvedPath(""))}
	for _, p := range []string{cfg.Storage.Database.Path, cfg.Storage.Encryption.DEKPath, cfg.Storage.Encryption.SaltPath} {
		if p != "" {
			dirs = append(dirs, filepath.Dir(p))
		}
	}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	return dirs
}

// writePublicCA writes the root certificate (public) as PEM, 0644.
func writePublicCA(path string, rootDER []byte) error {
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	return securefiles.SecureWriteFileSync(filepath.Dir(path), filepath.Base(path), data, 0o644)
}

// privateCAAuditor adapts the core's audit methods to privateca.Auditor.
type privateCAAuditor struct{ c *core.KeyorixCore }

func (a privateCAAuditor) AuditTLSCACreated(ctx context.Context, e privateca.CACreated) error {
	return a.c.AuditTLSCACreated(ctx, e.RootFingerprint, e.IssuerFingerprint, e.Names, e.CALifetime, e.LeafLifetime, e.RootKeyMode)
}

func (a privateCAAuditor) AuditTLSLeafIssued(ctx context.Context, e privateca.LeafIssued) error {
	return a.c.AuditTLSLeafIssued(ctx, e.Serial, e.Fingerprint, e.SANs, e.NotAfter, e.Replica)
}

func (a privateCAAuditor) AuditTLSLeafRenewalFailed(ctx context.Context, step, errClass string) {
	a.c.AuditTLSLeafRenewalFailed(ctx, step, errClass)
}
