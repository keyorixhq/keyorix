package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
)

// wireAuditAnchorPublication turns on audit.anchor_publication.dir (ADR-127
// §5, A1.4, #5249): each signed checkpoint is published to the directory, the
// newest anchor is read at start and on every full verification, and an
// existing trail gets its catch-up anchor and marker event now. A directory
// that is missing or cannot be read refuses the start rather than being
// treated as empty (§5.4). It runs after wireSecretEncryption, so the
// watermark is seeded before the directory raises it.
func wireAuditAnchorPublication(cw *coreWiring) error {
	dir := cw.cfg.Audit.AnchorPublication.Dir
	if dir == "" {
		return nil
	}
	checkCtx, checkCancel := context.WithTimeout(context.Background(), core.AuditAnchorReadCeiling)
	warning, err := auditanchor.CheckAtStart(checkCtx, dir, core.AuditAnchorIOTimeout)
	checkCancel()
	if err != nil {
		return err
	}
	if warning != "" {
		log.Printf("SECURITY: %s", warning)
	}
	if !cw.core.AuditCheckpointsAvailable() {
		log.Printf("SECURITY: %s %s is set, but there is no audit checkpoint key (storage.encryption.enabled is false): no anchor is published or read, and a rollback of the whole audit trail is not detected",
			config.AuditAnchorPublicationSettingName, dir)
		return nil
	}
	cw.core.SetAuditAnchorPublisher(auditanchor.New(dir))
	// The catch-up reads the whole directory again: the read's own ceiling,
	// plus the 30s the database steps had before.
	ctx, cancel := context.WithTimeout(context.Background(), core.AuditAnchorReadCeiling+30*time.Second)
	defer cancel()
	if err := cw.core.StartAuditAnchorPublication(ctx); err != nil {
		return fmt.Errorf("%s: %w", config.AuditAnchorPublicationSettingName, err)
	}
	return nil
}
