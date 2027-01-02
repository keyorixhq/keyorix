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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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
	trail, err := archivePublicationFact(stagingDir, manifest, ck)
	if err != nil || trail == "" {
		return err
	}
	return emptyConfiguredAnchorDirError(configured.Path, trail)
}

// archivePublicationFact names where the archive shows anchor publication was
// on: its audit trail carries the marker, or its retention anchor, authentic
// under ck, carries the marker's id because a purge removed the row (D2 of
// FABLE-INFOSEC-AUDIT-1). It returns "" when the archive shows neither.
func archivePublicationFact(stagingDir string, manifest backupfmt.Manifest, ck auditCheckpointKey) (string, error) {
	marked, err := archiveHasAuditEvent(stagingDir, manifest, core.AuditAnchorPublicationMarkerEvent)
	if err != nil {
		return "", fmt.Errorf("search the archive's audit trail for %s: %w", core.AuditAnchorPublicationMarkerEvent, err)
	}
	if marked {
		return "this archive's audit trail", nil
	}
	val, found, err := archiveMetadataValue(stagingDir, manifest, auditRetentionAnchorMetadataKey)
	if err != nil {
		return "", fmt.Errorf("read the archive's retention anchor: %w", err)
	}
	if !found {
		return "", nil
	}
	if a, ok := auditverify.ParseRetentionAnchorValue(val); ok && a.PublicationSince != 0 &&
		a.KeyVersion == ck.version && a.SigMatches(ck.key) {
		return fmt.Sprintf("this archive's signed retention anchor (marker event #%d, since purged)", a.PublicationSince), nil
	}
	return "", nil
}

// refuseConfiguredAnchorDirWithoutOwnAnchor is ADR-127 B4 for a restore, the
// rule the server applies at start (internal/core readAuditAnchorDir): the
// configured directory holds files, none authenticates under the archive's
// checkpoint key (a file that only claims the key version, with a signature
// that does not verify, does not count), and the archive shows publication was
// on. The deployment's anchors were replaced by files that cannot be checked
// (another key's anchors, forged or junk files), which is an empty directory
// with decoys; restoring would install a trail the first start reads BROKEN.
// There is no --allow-rollback override, as for the empty directory. A file
// that authenticates under the archive's key is this deployment's anchor
// whatever it certifies: the unbound refusal and the reference comparison
// handle it. Two cases keep the server's not_proven and are not refused here:
// an archive whose seal records fail their MAC (the check before install
// refuses it with the seal's own reason when the manifest checkpoint is under
// the archive's key version, archiveSealedHighWater; under another version it
// is not checked there and the server's not_proven stands), and the
// replaced-key window (archiveReplacedKeyWindow).
func refuseConfiguredAnchorDirWithoutOwnAnchor(configured *auditverify.AnchorDir, stagingDir string, manifest backupfmt.Manifest, ck auditCheckpointKey, seals []*auditverify.Seal) error {
	if configured == nil || len(configured.Files) == 0 {
		return nil
	}
	foreignKIDs := map[string]bool{}
	bindings := auditverify.AnchorBindings(seals)
	for _, f := range configured.Files {
		if f.Bundle == nil {
			continue
		}
		if f.Bundle.KeyVersion == ck.version {
			// Only a file that authenticates is this deployment's anchor
			// (under any seal list prefix, as the server counts it); one that
			// merely claims the key version is a decoy.
			if _, _, ok := auditverify.AuthenticateAnchor(f.Bundle, [][]byte{ck.key}, bindings); ok {
				return nil
			}
			continue
		}
		foreignKIDs[f.Bundle.KeyVersion] = true
	}
	for _, s := range seals {
		if !s.MACValid(ck.key) {
			return nil
		}
	}
	trail, err := archivePublicationFact(stagingDir, manifest, ck)
	if err != nil || trail == "" {
		return err
	}
	inWindow, err := archiveReplacedKeyWindow(stagingDir, manifest, ck, foreignKIDs)
	if err != nil || inWindow {
		return err
	}
	return noOwnAnchorConfiguredDirError(configured.Path, len(configured.Files), "this archive's", trail)
}

// archiveReplacedKeyWindow is replacedKeyWindow over the archive's staged
// system_metadata and audit_events rows.
func archiveReplacedKeyWindow(stagingDir string, manifest backupfmt.Manifest, ck auditCheckpointKey, foreignKIDs map[string]bool) (bool, error) {
	return replacedKeyWindow(ck, foreignKIDs,
		func(key string) (string, bool, error) { return archiveMetadataValue(stagingDir, manifest, key) },
		func(digest string) (bool, error) {
			return archiveHasAuditEventMatching(stagingDir, manifest, auditAnchorRepublishedEvent,
				func(description string) bool { return strings.Contains(description, digest) })
		})
}

// replacedKeyWindow reports whether a trail is in the window after a
// checkpoint key change and before the first anchor under the new key (the
// server's replaced-key exception, internal/core auditReplacedKeyVersion): its
// newest key transition record moved to ck's version and authenticates under
// ck, the directory holds an anchor under the replaced version (foreignKIDs),
// and the trail holds no record that an anchor was published since (the
// audit_anchor_republished row for that transition, or the
// system.audit_anchor_republished event naming its digest). metadata reads a
// system_metadata row, republishedEvent searches the trail for the event. An
// unreadable transition record opens no window.
func replacedKeyWindow(ck auditCheckpointKey, foreignKIDs map[string]bool, metadata func(key string) (string, bool, error), republishedEvent func(digest string) (bool, error)) (bool, error) {
	val, found, err := metadata(auditKeyTransitionsMetadataKey)
	if err != nil {
		return false, fmt.Errorf("read the key transition record: %w", err)
	}
	if !found {
		return false, nil
	}
	recs, perr := auditverify.ParseKeyTransitions(val)
	if perr != nil || len(recs) == 0 {
		return false, nil //nolint:nilerr // a malformed record opens no window; verification reports it
	}
	tr := recs[len(recs)-1]
	if tr.NewKID != ck.version || !tr.NewMACValid(ck.key) || !foreignKIDs[tr.OldKID] {
		return false, nil
	}
	digest := tr.Digest()
	row, found, err := metadata(auditAnchorRepublishedMetadataKey)
	if err != nil {
		return false, fmt.Errorf("read the %s record: %w", auditAnchorRepublishedMetadataKey, err)
	}
	if found && hmac.Equal([]byte(row), []byte(auditAnchorRepublishedValue(ck, tr.Seq, digest))) {
		return false, nil
	}
	republished, err := republishedEvent(digest)
	if err != nil {
		return false, fmt.Errorf("search the audit trail for %s: %w", auditAnchorRepublishedEvent, err)
	}
	return !republished, nil
}

// The replaced-key window's records (internal/core audit_anchor_publication.go
// and audit_key_transition.go; core's constants are unexported).
const (
	auditKeyTransitionsMetadataKey    = "audit_key_transitions"
	auditAnchorRepublishedMetadataKey = "audit_anchor_republished"
	auditAnchorRepublishedEvent       = "system.audit_anchor_republished"
)

// auditAnchorRepublishedValue is the row internal/core writes once an anchor
// under ck is published after the key transition #seq with digest.
func auditAnchorRepublishedValue(ck auditCheckpointKey, seq int, digest string) string {
	mac := hmac.New(sha256.New, ck.key)
	mac.Write([]byte("auditanchorrepub-v1\x00" + ck.version + "\x00" + strconv.Itoa(seq) + "\x00" + digest))
	return strings.Join([]string{"aar-v1", strconv.Itoa(seq), digest, hex.EncodeToString(mac.Sum(nil))}, "\x1f")
}

// archiveHasAuditEvent reports whether the archive's staged audit_events rows
// hold an event of eventType (the staged file is checksum-verified by
// ExtractArchive and covered by the manifest signature the caller checked).
func archiveHasAuditEvent(stagingDir string, manifest backupfmt.Manifest, eventType string) (bool, error) {
	return archiveHasAuditEventMatching(stagingDir, manifest, eventType, nil)
}

// archiveHasAuditEventMatching is archiveHasAuditEvent for an event whose
// description also satisfies match (nil matches every description).
func archiveHasAuditEventMatching(stagingDir string, manifest backupfmt.Manifest, eventType string, match func(description string) bool) (bool, error) {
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
		var row struct{ EventType, Description string }
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			return false, fmt.Errorf("decode staged audit_events row: %w", err)
		}
		if row.EventType == eventType && (match == nil || match(row.Description)) {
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
