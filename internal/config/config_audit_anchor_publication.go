package config

import (
	"fmt"
	"path/filepath"
)

// AuditAnchorPublicationSettingName is audit.anchor_publication.dir's
// dotted path (ADR-127 §5.1, Amendment 1).
const AuditAnchorPublicationSettingName = "audit.anchor_publication.dir"

// validateAuditAnchorPublication checks the key's shape only: an absolute,
// clean path. Whether the directory exists and can be read is a start
// refusal (ADR-127 D2, server/wire_audit_anchor.go via
// internal/auditanchor.CheckAtStart), checked against
// the file system at boot, not here.
func validateAuditAnchorPublication(c *Config) error {
	dir := c.Audit.AnchorPublication.Dir
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s must be an absolute path, got %q: a relative path would follow the working directory of whichever process starts the server", AuditAnchorPublicationSettingName, dir)
	}
	if filepath.Clean(dir) != dir {
		return fmt.Errorf("%s must be a clean path (no '..', '.', repeated or trailing separators), got %q; use %q", AuditAnchorPublicationSettingName, dir, filepath.Clean(dir))
	}
	return nil
}
