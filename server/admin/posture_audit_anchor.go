package admin

import (
	"fmt"
	"os"

	"github.com/keyorixhq/keyorix/internal/config"
)

// collectAuditAnchorPublicationPosture reports audit.anchor_publication.dir
// (ADR-127 A1.4). Off on PostgreSQL is informational, not a deviation:
// turning it on needs a location only the operator can choose. On, a
// directory the server would refuse to start with is a deviation, and so is
// a directory set without a checkpoint key (storage.encryption.enabled
// false): nothing is signed, so nothing is published or read.
func collectAuditAnchorPublicationPosture(cfg *config.Config, report *postureReport) {
	dir := cfg.Audit.AnchorPublication.Dir
	if dir == "" {
		switch cfg.Storage.Type {
		case "postgres", "postgresql":
			report.info("audit anchor publication is off: a whole-trail rollback is not detected " +
				"(set " + config.AuditAnchorPublicationSettingName + "; docs/operator/known-limitations.md)")
		}
		return
	}
	if !cfg.Storage.Encryption.Enabled {
		report.deviate("audit-anchor-publication", fmt.Sprintf("%s %s is set, but storage.encryption.enabled is false: there is no checkpoint key, so no anchor is published or read and a whole-trail rollback is not detected", config.AuditAnchorPublicationSettingName, dir))
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		report.deviate("audit-anchor-publication", fmt.Sprintf("%s %s cannot be read (%v): the server refuses to start with it", config.AuditAnchorPublicationSettingName, dir, err))
		return
	}
	report.info(fmt.Sprintf("audit anchor publication: on, into %s (%d entries)", dir, len(entries)))
}
