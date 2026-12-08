// restore_anchor_dir.go: `admin restore --anchor-dir` (ADR-129 §5.3, §5.4,
// §5.5). Each directory of export-checkpoint files is read with the shared
// reader (auditverify.ReadAnchorDir); every anchor is authenticated with the
// archive's own checkpoint key under each seal list the archive holds. The
// newest anchor under the archive's full seal list joins the witness file
// and the destination floor as a reference (checkRollbackProtectionAnchored).
// Nothing here writes: an anchor directory is never written, renamed or
// lowered, and a directory restore itself writes into is refused as one.
package admin

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/secretenv"
)

var restoreAnchorDirs []string

func init() {
	restoreCmd.Flags().StringArrayVar(&restoreAnchorDirs, "anchor-dir", nil,
		"A directory of 'export-checkpoint' files kept outside the database: its newest anchor under this archive's key and seal list is a rollback reference (repeatable, one per replica's directory)")
}

// restoreAnchorFile is one authenticated anchor: the checkpoint it certifies
// with Seals set to the seal list it authenticated under.
type restoreAnchorFile struct {
	path string
	dir  string
	cp   *auditverify.Checkpoint
}

// restoreAnchors is what the anchor directories say about this archive.
// newest is the newest anchor under the archive's full seal list; unbound
// is the first anchor that claims the archive's key version but
// authenticates under none of its seal lists (exported after an accepted
// loss the archive predates, or altered).
type restoreAnchors struct {
	newest       *restoreAnchorFile
	unbound      *restoreAnchorFile
	archiveSeals int
	lines        []string
}

// restoreWriteDirsFor lists the directories a restore into cfg writes into:
// the database's (SQLite), the key files' and the restore journal's (next to
// the database or the first key file, both already listed).
func restoreWriteDirsFor(cfg *config.Config, isPG bool, dbPath string, targetKeyPaths []string) ([]string, error) {
	var writeDirs []string
	if !isPG {
		writeDirs = append(writeDirs, filepath.Dir(dbPath))
	}
	for _, p := range targetKeyPaths {
		writeDirs = append(writeDirs, filepath.Dir(p))
	}
	journal, err := restorejournal.Path(cfg)
	if err != nil {
		return nil, err
	}
	if journal != "" {
		writeDirs = append(writeDirs, filepath.Dir(journal))
	}
	return writeDirs, nil
}

// refuseRestoreIntoAnchorDirs refuses --anchor-dir naming a directory restore
// writes into. It runs before the database server lock is taken: the lock file
// lives beside the database, so taking it first would already write into the
// anchor directory the refusal is there to protect. It only derives paths
// from cfg (no file is created or read beyond stat), and with no --anchor-dir
// it does nothing.
func refuseRestoreIntoAnchorDirs(cfg *config.Config) error {
	if len(restoreAnchorDirs) == 0 {
		return nil
	}
	isPG := isPostgresStorage(cfg)
	dbPath := cfg.Storage.Database.Path
	if dbPath == "" {
		dbPath = "./secrets.db"
	}
	targetKeyPaths, err := expectedKeyFilePaths(cfg)
	if err != nil {
		return err
	}
	writeDirs, err := restoreWriteDirsFor(cfg, isPG, dbPath, targetKeyPaths)
	if err != nil {
		return err
	}
	return refuseWriteDirsAsAnchorDirs(restoreAnchorDirs, writeDirs)
}

// readRestoreAnchorDirsFor reads --anchor-dir for a restore into cfg (see
// restoreWriteDirsFor for the directories restore writes into).
func readRestoreAnchorDirsFor(cfg *config.Config, isPG bool, dbPath string, targetKeyPaths []string) ([]*auditverify.AnchorDir, error) {
	if len(restoreAnchorDirs) == 0 {
		return nil, nil
	}
	writeDirs, err := restoreWriteDirsFor(cfg, isPG, dbPath, targetKeyPaths)
	if err != nil {
		return nil, err
	}
	return readRestoreAnchorDirs(restoreAnchorDirs, writeDirs)
}

// refuseWriteDirsAsAnchorDirs refuses a path in paths that is one of
// writeDirs (the database's, a key file's or the journal's directory),
// because restore must never write in an anchor directory.
func refuseWriteDirsAsAnchorDirs(paths, writeDirs []string) error {
	for _, p := range paths {
		p = filepath.Clean(p)
		for _, w := range writeDirs {
			if sameDir(p, w) {
				return fmt.Errorf("--anchor-dir %s is a directory this restore writes into (database, key files or restore journal): "+
					"keep the anchors in a directory of their own, outside the database's and key files' directories", p)
			}
		}
	}
	return nil
}

// readRestoreAnchorDirs reads each --anchor-dir once (repeats of the same
// cleaned path are read once). A directory that is missing or unreadable, or
// an anchor file in it that cannot be read, refuses naming the path; so does
// a directory restore writes into (refuseWriteDirsAsAnchorDirs).
func readRestoreAnchorDirs(paths, writeDirs []string) ([]*auditverify.AnchorDir, error) {
	if err := refuseWriteDirsAsAnchorDirs(paths, writeDirs); err != nil {
		return nil, err
	}
	var out []*auditverify.AnchorDir
	seen := map[string]bool{}
	for _, p := range paths {
		p = filepath.Clean(p)
		if seen[p] {
			continue
		}
		seen[p] = true
		fmt.Fprintf(os.Stderr, "Reading anchor directory %s...\n", p)
		d, err := auditverify.ReadAnchorDir(p)
		if err != nil {
			return nil, fmt.Errorf("--anchor-dir: %w (an anchor directory that cannot be read is not treated as empty)", err)
		}
		out = append(out, d)
	}
	return out, nil
}

// absOrSame is p made absolute for a message, or p if that fails.
func absOrSame(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// sameDir reports whether a and b name the same directory. Equal absolute
// paths are the fast path; otherwise both are stat'ed and compared with
// os.SameFile, which sees through symlinks, bind mounts and a differently
// cased spelling on a case-insensitive filesystem (string comparison does
// not). A path that cannot be stat'ed is not the same directory.
func sameDir(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return false
	}
	if aa == bb {
		return true
	}
	ia, err1 := os.Stat(aa)
	ib, err2 := os.Stat(bb)
	return err1 == nil && err2 == nil && os.SameFile(ia, ib)
}

// archiveSealRecords returns the archive's audit seal records, read from
// its staged system_metadata rows (checksum-verified by ExtractArchive and
// covered by the manifest signature the caller has checked). No row: none.
func archiveSealRecords(stagingDir string, manifest backupfmt.Manifest) ([]*auditverify.Seal, error) {
	var tarName string
	for _, te := range manifest.Tables {
		if te.Name == "system_metadata" {
			tarName = te.TarName
			break
		}
	}
	if tarName == "" {
		return nil, nil
	}
	f, err := secretenv.OpenRegularNamed("staged system_metadata file", filepath.Join(stagingDir, tarName))
	if err != nil {
		return nil, fmt.Errorf("open staged system_metadata file: %w", err)
	}
	defer f.Close() //nolint:errcheck
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<30)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var row struct {
			Key   string
			Value string
		}
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			return nil, fmt.Errorf("decode staged system_metadata row: %w", err)
		}
		if row.Key == auditSealsMetadataKey {
			recs, err := auditverify.ParseSeals(row.Value)
			if err != nil {
				return nil, fmt.Errorf("the archive's audit seal records: %w", err)
			}
			return recs, nil
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read staged system_metadata file: %w", err)
	}
	return nil, nil
}

// auditSealsMetadataKey is the system_metadata key of the seal records
// (internal/core's auditSealsKey; core's constant is unexported).
const auditSealsMetadataKey = "audit_seals" // #nosec G101 -- metadata key name, not a credential

// classifyRestoreAnchors authenticates every anchor in dirs with the
// archive's checkpoint key under each seal list the archive holds, and
// describes what it found. An anchor signed under another key version (a key
// epoch before rotate-kek, a stale replica) or a file that is not an anchor
// is reported, never trusted and never a refusal on its own (ADR-129 §3 item
// 5). An anchor under an earlier seal list than the archive's is older than
// the archive by seal order and is reported, not counted.
func classifyRestoreAnchors(dirs []*auditverify.AnchorDir, ck auditCheckpointKey, seals []*auditverify.Seal) *restoreAnchors {
	bindings := auditverify.AnchorBindings(seals)
	n := len(seals)
	out := &restoreAnchors{archiveSeals: n}
	paths := make([]string, 0, len(dirs))
	for _, d := range dirs {
		paths = append(paths, d.Path)
	}
	out.lines = append(out.lines, "anchors read from: "+strings.Join(paths, ", "))
	for _, d := range dirs {
		var counting, preSeal, foreign, unbound int
		var notAnchors []string
		for _, f := range d.Files {
			b := f.Bundle
			switch {
			case b == nil:
				notAnchors = append(notAnchors, fmt.Sprintf("%s: %s", f.Path, f.Problem))
				continue
			case b.KeyVersion != ck.version:
				foreign++
				continue
			}
			cp := &auditverify.Checkpoint{ChainedEvents: b.ChainedEvents, HeadID: b.HeadID, HeadHash: b.HeadHash, KeyVersion: b.KeyVersion}
			_, k, ok := auditverify.AuthenticateAnchor(b, [][]byte{ck.key}, bindings)
			if !ok {
				unbound++
				if out.unbound == nil {
					out.unbound = &restoreAnchorFile{path: f.Path, dir: d.Path, cp: cp}
				}
				continue
			}
			cp.Seals = bindings[k].Seals
			if k < n {
				preSeal++
				continue
			}
			counting++
			if out.newest == nil || auditverify.HighWaterOrder(cp, out.newest.cp) > 0 {
				out.newest = &restoreAnchorFile{path: f.Path, dir: d.Path, cp: cp}
			}
		}
		line := fmt.Sprintf("  %s: %d authenticate under this archive's key and seal list, %d from before an accepted loss this archive holds (older, not counted), "+
			"%d signed under another key version (another key epoch or a stale replica; not trusted), %d under this key but a seal list this archive does not hold, %d not anchors",
			d.Path, counting, preSeal, foreign, unbound, len(notAnchors))
		switch {
		case d.Ignored == 1:
			line += ", 1 other entry ignored (not *.json)"
		case d.Ignored > 1:
			line += fmt.Sprintf(", %d other entries ignored (not *.json)", d.Ignored)
		}
		out.lines = append(out.lines, line)
		for _, na := range notAnchors {
			out.lines = append(out.lines, "    "+na)
		}
	}
	if out.newest != nil {
		out.lines = append(out.lines, fmt.Sprintf("  newest anchor: %s certifies %d events through #%d", out.newest.path, out.newest.cp.ChainedEvents, out.newest.cp.HeadID))
	} else {
		out.lines = append(out.lines, "  no anchor in these directories authenticates under this archive's key and seal list: none of them is a reference for this restore")
	}
	out.lines = append(out.lines, "  if each replica keeps its own anchor directory, copy every replica's anchor directory to this host and pass each with --anchor-dir "+
		"(this restore compared the archive with the directories above only)")
	return out
}

// acceptLossHints is ADR-129 §5.4's line for a rollback restore past the
// anchors: they stay, and only an audited acceptance may declare the events
// beyond the archive gone. archiveSigned is the archive's certified count.
func (a *restoreAnchors) acceptLossHints(archiveSigned int64) []string {
	if a == nil {
		return nil
	}
	const tail = "after the restore, accept the loss with admin audit accept-loss (the chain reads BROKEN until then once servers read anchors at start)"
	var out []string
	if a.unbound != nil {
		out = append(out, fmt.Sprintf("the anchor %s in %s certifies a trail past an accepted loss this archive does not hold: %s", a.unbound.path, a.unbound.dir, tail))
	}
	if a.newest != nil && a.newest.cp.ChainedEvents > archiveSigned {
		out = append(out, fmt.Sprintf("the anchors in %s certify %d events beyond this archive: %s", a.newest.dir, a.newest.cp.ChainedEvents-archiveSigned, tail))
	}
	return out
}
