package admin

import (
	"context"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditAnchorPublicationLine is the `admin validate` warning of ADR-127 A1.2
// (127-C11): with audit.anchor_publication.dir set, every checkpoint written
// (by a server, accept-loss, rotate-kek or migrate-provider) is published
// into it, so a newest checkpoint without its anchor file there means the
// last publication failed. It is derived from the database and the directory,
// so it needs no record of the failure and also covers a failure in a process
// that has exited. "" when publication is off, encryption is off (posture
// reports that), there is no checkpoint yet, or the anchor is there.
func auditAnchorPublicationLine(cfg *config.Config) string {
	dir := cfg.Audit.AnchorPublication.Dir
	if dir == "" || !cfg.Storage.Encryption.Enabled {
		return ""
	}
	line := ""
	err := withUsableStorage(cfg, func(store corestorage.Storage) error {
		ctx := context.Background()
		cp, err := store.LatestAuditCheckpoint(ctx)
		if err != nil || cp == nil {
			return err
		}
		published, err := auditanchor.New(dir).AnchorPublished(ctx, auditAnchorOfCheckpoint(cp))
		if err != nil {
			return fmt.Errorf("look for the anchor of checkpoint #%d in %s: %w", cp.ID, dir, err)
		}
		if !published {
			line = fmt.Sprintf("WARNING: the newest audit checkpoint #%d (%d events through #%d, key version %s) is not published in %s (%s): "+
				"the last publication failed. Until an anchor of it is there, a rollback of the whole audit trail past the newest anchor in that "+
				"directory is not detected. Fix the directory and start the server: its start publishes the newest checkpoint.",
				cp.ID, cp.ChainedEvents, cp.HeadID, cp.KeyVersion, dir, config.AuditAnchorPublicationSettingName)
		}
		return nil
	})
	if err != nil {
		return fmt.Sprintf("WARNING: could not check that the newest audit checkpoint is published in %s (%s): %v",
			dir, config.AuditAnchorPublicationSettingName, err)
	}
	return line
}

// auditAnchorOfCheckpoint is the anchor a publisher writes for cp (the file
// name is derived from it).
func auditAnchorOfCheckpoint(cp *models.AuditCheckpoint) ports.AuditAnchor {
	return ports.AuditAnchor{ChainedEvents: cp.ChainedEvents, HeadID: cp.HeadID, HeadHash: cp.HeadHash,
		KeyVersion: cp.KeyVersion, Signature: cp.Signature, AnchorToken: cp.AnchorToken, AnchorProvider: cp.AnchorProvider}
}
