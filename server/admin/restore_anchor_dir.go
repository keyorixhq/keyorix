// restore_anchor_dir.go: `admin restore --anchor-dir` (ADR-129 §5.1, §5.3,
// §5.4, §5.5). The configured audit.anchor_publication.dir is read whether or
// not the flag is given (anchorDirSources). Each directory of export-checkpoint files is read with the shared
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
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
)

var restoreAnchorDirs []string

func init() {
	restoreCmd.Flags().StringArrayVar(&restoreAnchorDirs, "anchor-dir", nil,
		"A directory of 'export-checkpoint' files kept outside the database: its newest anchor under this archive's key and seal list is a rollback reference (repeatable, one per replica's directory; audit.anchor_publication.dir is read as well)")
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
// loss the archive predates, or altered). foreign is the anchor with the
// highest head id among those signed under another key version (not
// authenticated, cp.KeyVersion names its version): one past the archive's
// head certifies more than the archive holds (D1, checkRollbackProtectionAnchored).
type restoreAnchors struct {
	newest       *restoreAnchorFile
	unbound      *restoreAnchorFile
	foreign      *restoreAnchorFile
	keyVersion   string // the archive's checkpoint key version
	archiveSeals int
	lines        []string
}

// restoreWriteDirsFor lists the directories a restore into cfg writes into:
// the database's (SQLite), the key files' and the restore journal's (next to
// the database or the first key file, both already listed).
func restoreWriteDirsFor(cfg *config.Config, isPG bool, dbPath string, targetKeyPaths []string) ([]string, error) {
	var writeDirs []string
	if !isPG {
		// The directory of the file the server opens, not of the raw string.
		dbFile := dbPath
		if file, isRealFile := sqlitepath.DatabaseFile(dbPath); isRealFile {
			dbFile = file
		}
		writeDirs = append(writeDirs, filepath.Dir(dbFile))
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

// refuseRestoreIntoAnchorDirs refuses an anchor directory (configured or
// --anchor-dir) that is a directory restore writes into, and an empty
// --anchor-dir. It runs before the database server lock is taken: the lock
// file lives beside the database, so taking it first would already write into
// the anchor directory the refusal is there to protect. It only derives paths
// from cfg (no file is created or read beyond stat), and with no anchor
// directory it does nothing.
func refuseRestoreIntoAnchorDirs(cfg *config.Config) error {
	srcs, err := anchorDirSources(cfg.Audit.AnchorPublication.Dir, restoreAnchorDirs)
	if err != nil || len(srcs) == 0 {
		return err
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
	return refuseWriteDirsAsAnchorDirs(srcs, writeDirs)
}

// readRestoreAnchorDirsFor reads the anchor directories of a restore into cfg
// (anchorDirSources; see restoreWriteDirsFor for the directories restore
// writes into). configured is the configured directory as read, nil when none
// is set.
func readRestoreAnchorDirsFor(cfg *config.Config, isPG bool, dbPath string, targetKeyPaths []string) (dirs []*auditverify.AnchorDir, configured *auditverify.AnchorDir, err error) {
	srcs, err := anchorDirSources(cfg.Audit.AnchorPublication.Dir, restoreAnchorDirs)
	if err != nil || len(srcs) == 0 {
		return nil, nil, err
	}
	writeDirs, err := restoreWriteDirsFor(cfg, isPG, dbPath, targetKeyPaths)
	if err != nil {
		return nil, nil, err
	}
	return readRestoreAnchorDirs(srcs, writeDirs)
}

// refuseWriteDirsAsAnchorDirs refuses an anchor directory in srcs that is one
// of writeDirs (the database's, a key file's or the journal's directory),
// because restore must never write in an anchor directory.
func refuseWriteDirsAsAnchorDirs(srcs []anchorDirSource, writeDirs []string) error {
	for _, s := range srcs {
		for _, w := range writeDirs {
			if sameDir(s.path, w) {
				return fmt.Errorf("%s %s is a directory this restore writes into (database, key files or restore journal): "+
					"keep the anchors in a directory of their own, outside the database's and key files' directories", s.label, s.path)
			}
		}
	}
	return nil
}

// readRestoreAnchorDirs reads each anchor directory once (anchorDirSources
// has removed repeats). A directory that is missing or unreadable, or an
// anchor file in it that cannot be read, refuses naming the path and where it
// was named; so does a directory restore writes into
// (refuseWriteDirsAsAnchorDirs).
func readRestoreAnchorDirs(srcs []anchorDirSource, writeDirs []string) (dirs []*auditverify.AnchorDir, configured *auditverify.AnchorDir, err error) {
	if err := refuseWriteDirsAsAnchorDirs(srcs, writeDirs); err != nil {
		return nil, nil, err
	}
	for _, s := range srcs {
		fmt.Fprintf(os.Stderr, "Reading anchor directory %s (%s)...\n", s.path, s.label)
		d, err := auditverify.ReadAnchorDir(s.path)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w (an anchor directory that cannot be read is not treated as empty)", s.label, err)
		}
		dirs = append(dirs, d)
		if s.configured {
			configured = d
		}
	}
	return dirs, configured, nil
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
	val, found, err := archiveMetadataValue(stagingDir, manifest, auditSealsMetadataKey)
	if err != nil || !found {
		return nil, err
	}
	recs, err := auditverify.ParseSeals(val)
	if err != nil {
		return nil, fmt.Errorf("the archive's audit seal records: %w", err)
	}
	return recs, nil
}

// archiveMetadataValue returns the value of the archive's staged
// system_metadata row key (checksum-verified by ExtractArchive and covered by
// the manifest signature the caller has checked); found is false for none.
func archiveMetadataValue(stagingDir string, manifest backupfmt.Manifest, key string) (val string, found bool, err error) {
	var tarName string
	for _, te := range manifest.Tables {
		if te.Name == "system_metadata" {
			tarName = te.TarName
			break
		}
	}
	if tarName == "" {
		return "", false, nil
	}
	path, err := backupfmt.StagedPath(stagingDir, tarName)
	if err != nil {
		return "", false, err
	}
	f, err := secretenv.OpenRegularNamed("staged system_metadata file", path)
	if err != nil {
		return "", false, fmt.Errorf("open staged system_metadata file: %w", err)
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
			return "", false, fmt.Errorf("decode staged system_metadata row: %w", err)
		}
		if row.Key == key {
			return row.Value, true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, fmt.Errorf("read staged system_metadata file: %w", err)
	}
	return "", false, nil
}

// refuseEmptyConfiguredAnchorDir refuses a restore whose configured anchor
// directory holds no anchor file while the archive shows publication was on:
// its audit trail carries the publication marker, or its retention anchor,
// authentic under ck, carries the marker's id because a purge removed the row
// (D2 of FABLE-INFOSEC-AUDIT-1). An empty directory is then evidence (the
// anchors were removed, or the wrong directory is mounted), not a fresh
// install (ADR-129 §5.3, §5.6; the server reads the same state BROKEN at
// start). A configured directory that is not set, or that holds files, is
// classified as usual.
func refuseEmptyConfiguredAnchorDir(configured *auditverify.AnchorDir, stagingDir string, manifest backupfmt.Manifest, ck auditCheckpointKey) error {
	if configured == nil || len(configured.Files) > 0 {
		return nil
	}
	marked, err := archiveHasAuditEvent(stagingDir, manifest, core.AuditAnchorPublicationMarkerEvent)
	if err != nil {
		return fmt.Errorf("search the archive's audit trail for %s: %w", core.AuditAnchorPublicationMarkerEvent, err)
	}
	if marked {
		return emptyConfiguredAnchorDirError(configured.Path, "this archive's audit trail")
	}
	val, found, err := archiveMetadataValue(stagingDir, manifest, auditRetentionAnchorMetadataKey)
	if err != nil {
		return fmt.Errorf("read the archive's retention anchor: %w", err)
	}
	if !found {
		return nil
	}
	if a, ok := auditverify.ParseRetentionAnchorValue(val); ok && a.PublicationSince != 0 &&
		a.KeyVersion == ck.version && a.SigMatches(ck.key) {
		return emptyConfiguredAnchorDirError(configured.Path,
			fmt.Sprintf("this archive's signed retention anchor (marker event #%d, since purged)", a.PublicationSince))
	}
	return nil
}

// archiveHasAuditEvent reports whether the archive's staged audit_events rows
// hold an event of eventType (the staged file is checksum-verified by
// ExtractArchive and covered by the manifest signature the caller checked).
func archiveHasAuditEvent(stagingDir string, manifest backupfmt.Manifest, eventType string) (bool, error) {
	var tarName string
	for _, te := range manifest.Tables {
		if te.Name == "audit_events" {
			tarName = te.TarName
			break
		}
	}
	if tarName == "" {
		return false, nil
	}
	path, err := backupfmt.StagedPath(stagingDir, tarName)
	if err != nil {
		return false, err
	}
	f, err := secretenv.OpenRegularNamed("staged audit_events file", path)
	if err != nil {
		return false, fmt.Errorf("open staged audit_events file: %w", err)
	}
	defer f.Close() //nolint:errcheck
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<30)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var row struct{ EventType string }
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			return false, fmt.Errorf("decode staged audit_events row: %w", err)
		}
		if row.EventType == eventType {
			return true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("read staged audit_events file: %w", err)
	}
	return false, nil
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
	out := &restoreAnchors{archiveSeals: n, keyVersion: ck.version}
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
			if b == nil {
				notAnchors = append(notAnchors, fmt.Sprintf("%s: %s", f.Path, f.Problem))
				continue
			}
			cp := &auditverify.Checkpoint{ChainedEvents: b.ChainedEvents, HeadID: b.HeadID, HeadHash: b.HeadHash, KeyVersion: b.KeyVersion}
			if b.KeyVersion != ck.version {
				foreign++
				if out.foreign == nil || cp.HeadID > out.foreign.cp.HeadID {
					out.foreign = &restoreAnchorFile{path: f.Path, dir: d.Path, cp: cp}
				}
				continue
			}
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
