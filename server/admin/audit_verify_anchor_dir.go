// audit_verify_anchor_dir.go: `admin verify-audit --anchor-dir` (ADR-127
// §5.4). Same flag semantics as `audit accept-loss --anchor-dir` and
// `admin restore --anchor-dir`: repeatable (one per replica's directory),
// each cleaned path read once with the shared reader
// (auditverify.ReadAnchorDir), and a directory that is missing or cannot be
// read, or an anchor file in it that cannot be read, refuses (exit 3) rather
// than reading as empty. Nothing here writes.
package admin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

var verifyAuditAnchorDirs []string

// anchorSourceDir is Result.AnchorSource for an anchor picked from
// --anchor-dir.
const anchorSourceDir = "anchor-dir"

func init() {
	verifyAuditCmd.Flags().StringArrayVar(&verifyAuditAnchorDirs, "anchor-dir", nil,
		"A directory of 'export-checkpoint' files kept outside the database (audit.anchor_publication.dir, or where your export-checkpoint runs write): its newest anchor under the checkpoint key and a seal list the trail holds is checked like --anchor (repeatable: the server's replicas share one directory, pass several for copies taken off other hosts; needs --checkpoint-key-file)")
}

// applyVerifyAuditAnchorDirs reads --anchor-dir into opts. An anchor from
// --anchor or audit.offline_anchor_path together with --anchor-dir is
// refused: which one is the reference would be ambiguous.
func applyVerifyAuditAnchorDirs(opts *auditverify.Options, anchorSource string) (string, error) {
	if len(verifyAuditAnchorDirs) == 0 {
		return anchorSource, nil
	}
	if opts.ExternalAnchor != nil {
		return anchorSource, errors.New("--anchor-dir cannot be combined with --anchor or audit.offline_anchor_path (" + anchorSource + "): pass one anchor source")
	}
	seen := map[string]bool{}
	for _, p := range verifyAuditAnchorDirs {
		p = filepath.Clean(p)
		if seen[p] {
			continue
		}
		seen[p] = true
		fmt.Fprintf(os.Stderr, "Reading anchor directory %s...\n", p)
		d, err := auditverify.ReadAnchorDir(p)
		if err != nil {
			return anchorSource, fmt.Errorf("--anchor-dir: %w (an anchor directory that cannot be read is not treated as empty)", err)
		}
		opts.AnchorDirs = append(opts.AnchorDirs, d)
	}
	return anchorSourceDir, nil
}
