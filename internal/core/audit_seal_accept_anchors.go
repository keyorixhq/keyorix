// audit_seal_accept_anchors.go — accept-loss reads a directory of
// export-checkpoint files as its witness (ADR-129 §5.1, §5.2, §5.5): the
// newest anchor that authenticates under the current key and seal list joins
// "certified before the loss" as the host witness file does, so on
// PostgreSQL, which has no witness file, a cut tail is measured and must be
// named. The command reads and parses the files (internal/core cannot import
// internal/auditverify); this file authenticates them under the seal lists
// the database holds and classifies them. Nothing here writes a file: an
// anchor directory is append-only and is never lowered.
package core

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// AuditAnchorFile is one `*.json` entry of an anchor directory, parsed by the
// command. Anchor is nil when Problem says why the entry is not an anchor.
type AuditAnchorFile struct {
	Path    string
	Anchor  *AuditLossAnchor
	Problem string
}

// AuditAnchorDir is one directory the command read (--anchor-dir).
type AuditAnchorDir struct {
	Path    string
	Files   []AuditAnchorFile
	Ignored int
}

// AuditAnchorDirReport is what the plan says about one directory: how many
// files authenticate under the current key and seal list (Counting), under
// an earlier seal list (PreSeal: exported before an accepted loss, not a
// reference for a new one), under another key version (ForeignEpoch: a key
// epoch before rotate-kek, or a stale replica; never trusted), and the
// entries that are not anchors, with why.
type AuditAnchorDirReport struct {
	Path         string
	Counting     int
	PreSeal      int
	ForeignEpoch int
	NotAnchors   []string
	Ignored      int
}

// auditDirAnchor is an anchor that authenticates under the binding of the
// first Seals seal records.
type auditDirAnchor struct {
	path  string
	a     *AuditLossAnchor
	seals int
}

// auditLossDirAnchors authenticates every anchor in dirs under the current
// key and each seal list the database holds (none, the first record, ...,
// all of them). An anchor that claims the current key version (a fingerprint
// of the key) but authenticates under none of them was exported under a
// seal list the database does not hold, or was altered: the export carries
// no binding, so the two cannot be told apart, and either way the database
// is not what the anchor certified. That refuses, as a witness file under a
// foreign seal list does. Anything else that does not authenticate is
// reported, never trusted and never a refusal on its own (ADR-129 §3 item 5).
func (c *KeyorixCore) auditLossDirAnchors(f *auditLossFindings, dirs []AuditAnchorDir) ([]auditDirAnchor, []AuditAnchorDirReport, error) {
	var out []auditDirAnchor
	reports := make([]AuditAnchorDirReport, 0, len(dirs))
	n := len(f.seals.recs)
	for _, d := range dirs {
		r := AuditAnchorDirReport{Path: d.Path, Ignored: d.Ignored}
		for _, file := range d.Files {
			a := file.Anchor
			if a == nil {
				r.NotAnchors = append(r.NotAnchors, fmt.Sprintf("%s: %s", file.Path, file.Problem))
				continue
			}
			if a.KeyVersion != c.auditCkptKeyVersion {
				r.ForeignEpoch++
				continue
			}
			cp := &models.AuditCheckpoint{ChainedEvents: a.ChainedEvents, HeadID: a.HeadID, HeadHash: a.HeadHash, KeyVersion: a.KeyVersion}
			k := -1
			for i := n; i >= 0 && k < 0; i-- {
				if b, ours := c.anchorSealBindingOf(f.seals.recs[:i], a.DeploymentID); ours && c.checkpointSigMatchesUnder(cp, b, a.Signature) {
					k = i
				}
			}
			if k < 0 {
				cur := c.boundSealBindingOf(f.seals.recs)
				return nil, nil, auditLossRefused("anchor file %s (%d events through #%d) claims the current key version %q but authenticates under none of the seal lists this database holds (%d seal(s), digest %s): the database, seal record included, was rolled back past an accepted loss the anchor was exported under, or the file was altered; investigate (compare the trail with the copies kept off the host) before accepting a loss",
					file.Path, a.ChainedEvents, a.HeadID, a.KeyVersion, cur.N, shortHash(cur.Digest))
			}
			if k == n {
				r.Counting++
			} else {
				r.PreSeal++
			}
			out = append(out, auditDirAnchor{path: file.Path, a: a, seals: k})
		}
		reports = append(reports, r)
	}
	return out, reports, nil
}

// auditLossNewestDirAnchor is the newest anchor under the full seal list (the
// highest count; the first in directory order on a tie), as a certification.
func auditLossNewestDirAnchor(anchors []auditDirAnchor, n int) *AuditSealCount {
	var best *AuditSealCount
	for _, d := range anchors {
		if d.seals == n && (best == nil || d.a.ChainedEvents > best.Events) {
			best = &AuditSealCount{Events: d.a.ChainedEvents, HeadID: d.a.HeadID, HeadHash: d.a.HeadHash, Source: "anchor file " + d.path}
		}
	}
	return best
}

// auditLossDirAnchorForks names each pair of anchors under the full seal
// list that certify the same count but different heads: two replicas (or one
// directory over time) that saw different trails, a fork or a rollback. Both
// are pins, so a head that still exists and does not match is refused; this
// says so when the heads are gone too.
func auditLossDirAnchorForks(anchors []auditDirAnchor, n int) []string {
	var out []string
	for i, x := range anchors {
		for _, y := range anchors[i+1:] {
			if x.seals == n && y.seals == n && x.a.ChainedEvents == y.a.ChainedEvents && (x.a.HeadID != y.a.HeadID || x.a.HeadHash != y.a.HeadHash) {
				out = append(out, fmt.Sprintf("anchor files %s (head #%d, %s) and %s (head #%d, %s) both certify %d events but name different heads: the trail forked or was rolled back between them; investigate before you confirm",
					x.path, x.a.HeadID, shortHash(x.a.HeadHash), y.path, y.a.HeadID, shortHash(y.a.HeadHash), x.a.ChainedEvents))
			}
		}
	}
	return out
}

// describeAnchorDirs is the plan's account of the directories read.
func describeAnchorDirs(reports []AuditAnchorDirReport, ref *AuditSealCount, forks []string) []string {
	if len(reports) == 0 {
		return nil
	}
	paths := make([]string, 0, len(reports))
	for _, r := range reports {
		paths = append(paths, r.Path)
	}
	out := []string{"  anchors read from: " + strings.Join(paths, ", ")}
	for _, r := range reports {
		line := fmt.Sprintf("    %s: %d authenticate under the current key and seal list, %d from before an earlier accepted loss (not counted), %d signed under another key version (another key epoch or a stale replica; not trusted), %d not anchors",
			r.Path, r.Counting, r.PreSeal, r.ForeignEpoch, len(r.NotAnchors))
		switch {
		case r.Ignored == 1:
			line += ", 1 other entry ignored (not *.json)"
		case r.Ignored > 1:
			line += fmt.Sprintf(", %d other entries ignored (not *.json)", r.Ignored)
		}
		out = append(out, line)
		for _, na := range r.NotAnchors {
			out = append(out, "      "+na)
		}
	}
	if ref != nil {
		out = append(out, fmt.Sprintf("  newest anchor: %s certifies %d events through #%d", strings.TrimPrefix(ref.Source, "anchor file "), ref.Events, ref.HeadID))
	} else {
		out = append(out, "  no anchor in these directories authenticates under the current key and seal list: none of them certifies the trail")
	}
	for _, fk := range forks {
		out = append(out, "  "+fk)
	}
	out = append(out, "  if each replica keeps its own anchor directory, copy every replica's directory to this host and pass each with --anchor-dir before you confirm")
	return out
}
