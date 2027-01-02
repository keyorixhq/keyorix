package main

import (
	"context"
	"fmt"
	"log"

	"github.com/keyorixhq/keyorix/internal/audit/siem"
	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

// wireAuditSkipReads is a core wiring step (coreWiringSteps in main.go).
func wireAuditSkipReads(cw *coreWiring) error {
	cfg, coreService, store := cw.cfg, cw.core, cw.store
	// ADR-112 Amendment 4: storage.database.insecure_audit_skip_reads. Set before
	// the server serves anything. The every-start WARNING comes from the
	// registry (warnInsecureSettingsInEffect); the every-start audit event is
	// written here so the chain itself records the window reads went unaudited.
	coreService.SetInsecureAuditSkipReads(cfg.Storage.Database.InsecureAuditSkipReads)
	if cfg.Storage.Database.InsecureAuditSkipReads {
		auditReadsSkippedStartup(store)
	}
	return nil
}

// wireAuditDurabilityNotice is a core wiring step (coreWiringSteps in main.go).
func wireAuditDurabilityNotice(cw *coreWiring) error {
	cfg := cw.cfg
	// Audit durability (ADR-112 Amendment 3, docs/specs/fast-audit-mode.md):
	// one INFO line every start with the effective level and its meaning.
	// Both levels are baseline, so this is never a WARNING and writes no
	// per-start audit event; a level change between two starts is audited by
	// the start-to-start settings diff (config.TrackedSettings).
	logAuditDurability(cfg)
	return nil
}

// wireSIEMForwarder is a core wiring step (coreWiringSteps in main.go).
func wireSIEMForwarder(cw *coreWiring) error {
	cfg, coreService := cw.cfg, cw.core
	// Wire native SIEM audit forwarding if configured. New returns (nil, nil)
	// when disabled, so SetAuditForwarder(nil) keeps forwarding off.
	if sc := cfg.Audit.SIEM; sc.Enabled {
		forwarder, ferr := siem.New(siem.Config{
			Enabled:                   sc.Enabled,
			Provider:                  siem.Provider(sc.Provider),
			Endpoint:                  sc.Endpoint,
			Token:                     sc.GetToken(),
			InsecureSkipVerify:        sc.InsecureSkipVerify,
			SpoolDir:                  sc.SpoolDir,
			AllowPrivateNetworkTarget: sc.AllowPrivateNetworkTarget,
			AllowInsecureTransport:    sc.AllowInsecureTransport,
		})
		if ferr != nil {
			return fmt.Errorf("failed to init SIEM audit forwarder: %w", ferr)
		}
		coreService.SetAuditForwarder(forwarder)
		log.Printf("SIEM audit forwarding enabled (provider=%s)", sc.Provider)
	}
	return nil
}

// wireAuditHighWaterWitness is a core wiring step (coreWiringSteps in main.go).
func wireAuditHighWaterWitness(cw *coreWiring) error {
	cfg, coreService := cw.cfg, cw.core
	// Wire the audit high-water rollback-protection witness file
	// (design-b3-backup-v2.md §6.3) for local/sqlite deployments only: a file
	// next to the one database file, on the one host that serves it.
	// PostgreSQL has `admin backup`/`admin restore` too (restore_postgres.go
	// compares against a witness anchored at the key directory), but the
	// server does not write one there, so on PostgreSQL a whole-trail rollback
	// (restoring an older snapshot) is not detected by this witness. With
	// several replicas a file on one host is not enough, and the witness must
	// not live in the database that is rolled back, so PostgreSQL uses a
	// directory of export-checkpoint files instead (ADR-127, ADR-129): `admin
	// restore --anchor-dir` and `admin audit accept-loss --anchor-dir` read it
	// offline, and with audit.anchor_publication.dir set the server publishes
	// into it and reads it back (wire_audit_anchor.go, #5249).
	if cfg.Storage.Type == "local" || cfg.Storage.Type == "sqlite" {
		coreService.SetAuditHighWaterWitnessPath(auditHighWaterWitnessPathFor(cfg.Storage.Database.Path))
		// CompleteAuditKeyTransition ran before the path was set: a witness a
		// key change left under the old key is mirrored now (#6114).
		if _, err := coreService.MirrorAuditWitnessAfterKeyChange(context.Background()); err != nil {
			log.Printf("audit high-water: %v", err)
		}
		// Compare the database with the witness before serving, not only at the
		// next checkpoint write (a schedule interval later): a database that
		// came back behind it reads broken from the start.
		if !cfg.AuditCheckpoints.Disabled {
			if _, err := coreService.CheckAuditWitnessAtStart(context.Background()); err != nil {
				log.Printf("WARNING: audit high-water: %v (the next checkpoint compares again)", err)
			}
		}
	}
	return nil
}

// auditHighWaterWitnessPathFor is the witness file beside the SQLite database
// the server opens for storage.database.path ("./secrets.db" when empty): its
// directory comes from sqlitepath.DatabaseFile, so a "file:" URI or DSN suffix
// keeps the witness beside the real database (admin verify-audit and accept-loss
// read the same place).
func auditHighWaterWitnessPathFor(dbPath string) string {
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	if file, isRealFile := sqlitepath.DatabaseFile(dbPath); isRealFile {
		dbPath = file
	}
	return auditverify.WitnessPath(dbPath)
}
