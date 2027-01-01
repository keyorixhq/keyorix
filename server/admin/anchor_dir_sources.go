// anchor_dir_sources.go: which anchor directories `admin restore` and `admin
// audit accept-loss` read (ADR-129 §5.1): the configured
// audit.anchor_publication.dir whether or not --anchor-dir is given, plus
// every --anchor-dir. A flag adds directories; it never replaces the
// configured one, so naming some other directory is no way around it.
package admin

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
)

// anchorDirSource is one anchor directory to read and where it was named.
type anchorDirSource struct {
	path       string // cleaned
	label      string // "--anchor-dir" or the configuration key
	configured bool
}

// anchorDirSources lists the configured directory (if set) first, then each
// --anchor-dir. An --anchor-dir given as an empty path is refused (cleaned,
// it would read the working directory). A flag naming the configured
// directory, or the same directory twice, is read once.
func anchorDirSources(configured string, flagDirs []string) ([]anchorDirSource, error) {
	var out []anchorDirSource
	if configured != "" {
		out = append(out, anchorDirSource{path: filepath.Clean(configured), label: config.AuditAnchorPublicationSettingName, configured: true})
	}
	for _, p := range flagDirs {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("--anchor-dir was given an empty path: name the directory of export-checkpoint files, or leave the flag out")
		}
		p = filepath.Clean(p)
		dup := false
		for _, s := range out {
			if s.path == p || sameDir(s.path, p) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, anchorDirSource{path: p, label: "--anchor-dir"})
		}
	}
	return out, nil
}

// emptyConfiguredAnchorDirError is the refusal when the configured directory
// holds no anchor while the trail carries the publication marker (ADR-129
// §5.6; the server reads the same state BROKEN at start). trail says whose
// trail holds the marker.
func emptyConfiguredAnchorDirError(dir, trail string) error {
	return fmt.Errorf("the anchor directory %s (%s) holds no anchor, but %s carries system.audit_anchor_publication_enabled: "+
		"anchor publication was on, so the anchors were removed or the wrong directory is mounted, and a rollback of the whole trail cannot be ruled out. "+
		"Nothing was written. Mount the directory that holds this deployment's anchors, or copy its anchor files back, then run the command again",
		dir, config.AuditAnchorPublicationSettingName, trail)
}

// noOwnAnchorConfiguredDirError is the offline form of ADR-127 B4 (the server
// reads the same state BROKEN at start, internal/core readAuditAnchorDir): the
// configured directory holds files, none of them is signed under this
// deployment's checkpoint key, and the trail shows publication was on. Files
// under another key or that are not anchors are not this deployment's anchors,
// so the directory is as good as empty. whose names the key and seal list
// ("this archive's", "this database's"); trail says whose trail holds the
// marker.
func noOwnAnchorConfiguredDirError(dir string, files int, whose, trail string) error {
	return fmt.Errorf("none of the %d files in the anchor directory %s (%s) is signed under %s checkpoint key, but %s carries system.audit_anchor_publication_enabled: "+
		"anchor publication was on, so this deployment's anchors were removed or replaced, or the wrong directory is mounted, and a rollback of the whole trail "+
		"cannot be ruled out. Nothing was written. Mount the directory that holds this deployment's anchors; or move these files out of the anchor directory "+
		"and keep them as evidence, copy this deployment's anchor files back, then run the command again",
		files, dir, config.AuditAnchorPublicationSettingName, whose, trail)
}
