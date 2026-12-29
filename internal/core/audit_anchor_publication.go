package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/protectedmetrics"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/prometheus/client_golang/prometheus"
)

// Published audit anchors (ADR-127 §5, Amendment 1). With
// audit.anchor_publication.dir set, every checkpoint this process writes is
// also written as an export-checkpoint file into a directory outside the
// database (ports.AuditAnchorPublisher, internal/auditanchor), so a rollback
// of the whole database, made while no server runs, is detectable afterwards.

var auditAnchorPublicationFailures = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "keyorix_audit_anchor_publication_failures_total",
	Help: "Audit checkpoints this process could not publish to audit.anchor_publication.dir (ADR-127 A1.2: full disk, unmounted volume, permissions). The checkpoint stands and audit writes continue; audit verify reports not_proven until a publication succeeds. Alert on any increase.",
})

func init() {
	protectedmetrics.MustRegister(auditAnchorPublicationFailures)
}

// auditAnchorPublication is the publisher and this process's publication
// state. nil on KeyorixCore when publication is off.
type auditAnchorPublication struct {
	pub ports.AuditAnchorPublisher

	mu sync.Mutex
	// failedSince is when the oldest publication failure not yet followed by
	// a success happened; zero when the newest attempt succeeded.
	failedSince time.Time
	lastErr     string

	// Set by readAuditAnchorDir (audit_anchor_read.go): the newest anchor
	// that authenticated, every anchor the last successful read authenticated
	// (a full verification checks each one's head row), what the last read
	// could not prove (not_proven) and what it proved wrong (BROKEN).
	newest      *ports.AuditAnchor
	newestPath  string
	authentic   []ports.AuditAnchorFile
	readProblem string
	broken      string
	// rolledBack is broken when an anchor proves the database was rolled
	// back past a seal: no checkpoint is signed over that trail
	// (auditAnchorCheckpointRefusal).
	rolledBack string

	// published is set by the first successful publication, markerWritten
	// once the trail is known to hold the marker event (audit_anchor_enable.go).
	published     bool
	markerWritten bool
	// republishedFor is the digest of the key transition this process has
	// recorded the first anchor under the new key for
	// (auditAnchorRepublished, below).
	republishedFor string
}

// SetAuditAnchorPublisher turns publication on (server wiring, from
// audit.anchor_publication.dir). nil leaves it off. Every call into p is
// bounded by AuditAnchorIOTimeout (audit_anchor_io.go).
func (c *KeyorixCore) SetAuditAnchorPublisher(p ports.AuditAnchorPublisher) {
	if p == nil {
		c.auditAnchors = nil
		return
	}
	c.auditAnchors = &auditAnchorPublication{pub: newBoundedAnchorPublisher(p)}
}

// AuditAnchorPublicationEnabled reports whether a publisher is wired.
func (c *KeyorixCore) AuditAnchorPublicationEnabled() bool { return c.auditAnchors != nil }

// auditAnchorOf is the published form of cp, a checkpoint signed under this
// process's binding (and so its deployment id).
func (c *KeyorixCore) auditAnchorOf(cp *models.AuditCheckpoint) ports.AuditAnchor {
	return ports.AuditAnchor{ChainedEvents: cp.ChainedEvents, HeadID: cp.HeadID, HeadHash: cp.HeadHash,
		KeyVersion: cp.KeyVersion, Signature: cp.Signature, AnchorToken: cp.AnchorToken, AnchorProvider: cp.AnchorProvider,
		DeploymentID: c.sealBinding().DeploymentID}
}

// publishAuditAnchor publishes cp, a checkpoint this process just committed.
// The caller holds WithAuditCheckpointLock and has run commitAuditCheckpoint's
// compare-and-set (ADR-127 A1.2: after the commit, after the mark, inside the
// lock, not in the transaction). A failure never fails the checkpoint and
// never refuses an audit write (A1.2: fail closed applies to reading only):
// it is logged, counted and reported as not_proven until a publication
// succeeds.
func (c *KeyorixCore) publishAuditAnchor(ctx context.Context, cp *models.AuditCheckpoint) {
	_, _ = c.publishAuditAnchorResult(ctx, cp)
}

// publishAuditAnchorResult is publishAuditAnchor returning the anchor's path,
// or why it was not published (already logged and counted), for a caller
// that tells an operator (accept-loss).
func (c *KeyorixCore) publishAuditAnchorResult(ctx context.Context, cp *models.AuditCheckpoint) (string, error) {
	ap := c.auditAnchors
	if ap == nil || cp == nil {
		return "", nil
	}
	ap.mu.Lock()
	broken := ap.broken
	ap.mu.Unlock()
	if broken != "" {
		// An anchor written now would fill the emptied directory and hide
		// the evidence, also when the database was rolled back with it.
		log.Printf("SECURITY: audit anchor for checkpoint #%d not published to %s while it reads BROKEN (%s); after checking the trail offline, copy an off-host anchor or an `admin audit export-checkpoint` file into it",
			cp.ID, ap.pub.Dir(), broken)
		return "", fmt.Errorf("not published while the directory reads BROKEN (%s)", broken)
	}
	path, err := ap.pub.PublishAuditAnchor(ctx, c.auditAnchorOf(cp))
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if err != nil {
		auditAnchorPublicationFailures.Inc()
		if ap.failedSince.IsZero() {
			ap.failedSince = c.now()
		}
		ap.lastErr = err.Error()
		log.Printf("SECURITY: audit anchor for checkpoint #%d (%d events) was not published to %s: %v (the checkpoint stands and audit writes continue; audit verify reports not_proven until a publication succeeds)",
			cp.ID, cp.ChainedEvents, ap.pub.Dir(), err)
		return "", err
	}
	if !ap.failedSince.IsZero() {
		log.Printf("audit anchor: publication to %s works again (%s)", ap.pub.Dir(), path)
	}
	ap.failedSince, ap.lastErr = time.Time{}, ""
	ap.published = true
	return path, nil
}

// publishSealedAuditAnchor publishes the checkpoint AcceptAuditLoss just
// wrote, the way a server publishes its own (ADR-127 A1.2: after the commit
// and the mark, inside the checkpoint lock). accept-loss runs without a
// server, so nothing has read the directory in this process: it is read
// first, under the new seal list, and an emptied directory behind the marker
// event or an anchor under a seal list this database does not hold (BROKEN)
// is left as it is, as a server leaves it. Anchors from before the seal are
// not evidence against it. A failure never undoes the acceptance; it is
// returned for the command to print (problem), with the anchor's path on
// success.
func (c *KeyorixCore) publishSealedAuditAnchor(ctx context.Context, cp *models.AuditCheckpoint) (path, problem string) {
	if c.auditAnchors == nil || cp == nil {
		return "", ""
	}
	c.readAuditAnchorDir(ctx)
	path, err := c.publishAuditAnchorResult(ctx, cp)
	if err != nil {
		return "", err.Error()
	}
	return path, ""
}

// PublishAuditAnchorAfterKeyChange is ADR-127 §5.5's re-publication: once
// rotate-kek or migrate-provider has committed the new key and the key
// transition has signed a fresh checkpoint under it, that checkpoint is
// published, so a server on the new key can use the directory straight away
// (the files already there are of the old key epoch: checkable offline, never
// counted online). Like publishSealedAuditAnchor, nothing has read the
// directory in this process: it is read first, under the new key, and a
// BROKEN one is left as found. A failure never undoes the key change; it is
// returned for the command to print (problem), with the anchor's path on
// success (also when the file was already there). Both are "" when
// publication is off or there is no checkpoint.
func (c *KeyorixCore) PublishAuditAnchorAfterKeyChange(ctx context.Context) (path, problem string) {
	if c.auditAnchors == nil || !c.AuditCheckpointsAvailable() {
		return "", ""
	}
	c.readAuditAnchorDir(ctx)
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		if _, err := c.loadAuditSeals(ctx); err != nil {
			return fmt.Errorf("read the audit seal record: %w", err)
		}
		cp, err := c.storage.LatestAuditCheckpoint(ctx)
		if err != nil {
			return fmt.Errorf("read the latest audit checkpoint: %w", err)
		}
		if cp == nil {
			return nil
		}
		if cp.KeyVersion != c.auditCkptKeyVersion || !c.checkpointSigMatchesUnder(cp, c.sealBinding(), cp.Signature) {
			return fmt.Errorf("the latest checkpoint #%d is not signed under the new key (the audit key transition did not write one); the server publishes after its next checkpoint", cp.ID)
		}
		path, err = c.publishAuditAnchorResult(ctx, cp)
		return err
	})
	if err != nil {
		return "", err.Error()
	}
	return path, ""
}

// auditAnchorVerdict is what publication adds to an audit verify report:
// broken when the anchor directory proves the trail was rolled back or its
// anchors were removed, otherwise the not_proven reasons ("" for none).
func (c *KeyorixCore) auditAnchorVerdict() (broken, notProven string) {
	ap := c.auditAnchors
	if ap == nil {
		return "", ""
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	var reasons []string
	if ap.readProblem != "" {
		reasons = append(reasons, ap.readProblem)
	}
	if !ap.failedSince.IsZero() {
		reasons = append(reasons, fmt.Sprintf("the newest checkpoint was not published since %s (%s): a rollback of the whole trail past it would not be detected",
			ap.failedSince.UTC().Format(time.RFC3339), ap.lastErr))
	}
	return ap.broken, strings.Join(reasons, "; ")
}

// auditAnchorPublishFailing reports whether the newest publication failed.
func (c *KeyorixCore) auditAnchorPublishFailing() bool {
	ap := c.auditAnchors
	if ap == nil {
		return false
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	return !ap.failedSince.IsZero()
}

// applyAuditAnchorToReport adds the anchor verdict to a report: broken
// overrides everything else; not_proven lowers a report that would otherwise
// read valid, sealed or repaired, and leaves a broken or already not_proven
// one as it is.
func (c *KeyorixCore) applyAuditAnchorToReport(r *AuditVerifyReport) {
	if r == nil {
		return
	}
	broken, notProven := c.auditAnchorVerdict()
	switch {
	case broken != "":
		if r.Reason == "" {
			r.Reason = broken
		} else if !strings.Contains(r.Reason, broken) {
			r.Reason += "; also: " + broken
		}
		r.Status = AuditVerifyStatusBroken
	case notProven == "" || r.Status == AuditVerifyStatusBroken || r.Status == AuditVerifyStatusNotProven:
		return
	default:
		r.Status = AuditVerifyStatusNotProven
		r.NotProvenReason = notProven
	}
	r.Valid = false
}

// PublishAuditAnchorCatchUp is ADR-127 A1.2's catch-up at start, after
// SeedAuditWatermark: under the checkpoint lock, publish the newest stored
// checkpoint when no file of its name exists. It closes the crash gap between
// a commit and its publication, and starts coverage when publication is
// turned on rather than at the next scheduled checkpoint. Only a checkpoint
// that authenticates under the current key and seal binding is published (a
// row planted in the database is not copied out as an anchor). Idempotent:
// a second start, or another replica, finds the file and writes nothing.
// It returns the stored checkpoint (nil when there is none) and whether it
// was published now; a failed write is reported like any publication failure
// and is not returned as an error.
func (c *KeyorixCore) PublishAuditAnchorCatchUp(ctx context.Context) (*models.AuditCheckpoint, bool, error) {
	ap := c.auditAnchors
	if ap == nil || !c.AuditCheckpointsAvailable() {
		return nil, false, nil
	}
	var (
		cp        *models.AuditCheckpoint
		published bool
	)
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		if _, err := c.loadAuditSeals(ctx); err != nil {
			return fmt.Errorf("read the audit seal record: %w", err)
		}
		latest, err := c.storage.LatestAuditCheckpoint(ctx)
		if err != nil {
			return fmt.Errorf("read the latest audit checkpoint: %w", err)
		}
		if latest == nil {
			return nil
		}
		cp = latest
		if latest.KeyVersion != c.auditCkptKeyVersion || !c.checkpointSigMatchesUnder(latest, c.sealBinding(), latest.Signature) {
			log.Printf("audit anchor: catch-up skipped: the latest checkpoint #%d does not authenticate under the current key and seal list (the next checkpoint write publishes)", latest.ID)
			return nil
		}
		exists, err := ap.pub.AnchorPublished(ctx, c.auditAnchorOf(latest))
		if err != nil {
			return fmt.Errorf("look for the anchor of checkpoint #%d in %s: %w", latest.ID, ap.pub.Dir(), err)
		}
		if exists {
			return nil
		}
		c.publishAuditAnchor(ctx, latest)
		published = !c.auditAnchorPublishFailing()
		return nil
	})
	return cp, published, err
}

// withAuditAnchor is applyAuditAnchorToReport for a full-walk report.
func (c *KeyorixCore) withAuditAnchor(r *AuditVerifyReport) *AuditVerifyReport {
	c.applyAuditAnchorToReport(r)
	return r
}

// The replaced-key exception of B4 (auditReplacedKeyVersion) is for the window
// between a checkpoint key change and the first anchor published under the
// new key. activeAuditKeyTransition alone does not bound it: it names the
// transition until the next rotation. So once this deployment's directory
// holds an anchor under the new key, that fact is recorded twice, both bound
// to the transition record's digest:
//   - the system_metadata row auditAnchorRepublishedKey, MACed under the new
//     key (survives a retention purge of the event; a forged row does not
//     authenticate);
//   - the in-chain event auditAnchorRepublishedEvent (removing it breaks the
//     chain; a purge may remove it, the row stays).
//
// Either one closes the window: from then on a directory holding only anchors
// under the replaced key reads BROKEN like any other directory without this
// deployment's anchors. Both are absent only in a database from before the
// first re-publication (the window itself), or after the row was deleted AND
// the event purged.
const (
	auditAnchorRepublishedKey    = "audit_anchor_republished"
	auditAnchorRepublishedEvent  = "system.audit_anchor_republished"
	auditAnchorRepublishedDomain = "auditanchorrepub-v1\x00"
	auditAnchorRepublishedTag    = "aar-v1"
)

func (c *KeyorixCore) auditAnchorRepublishedMAC(seq int, digest string) string {
	mac := hmac.New(sha256.New, c.auditCkptKey)
	mac.Write([]byte(auditAnchorRepublishedDomain + c.auditCkptKeyVersion + "\x00" + strconv.Itoa(seq) + "\x00" + digest))
	return hex.EncodeToString(mac.Sum(nil))
}

func (c *KeyorixCore) encodeAuditAnchorRepublished(tr *auditKeyTransition) string {
	d := tr.digest()
	return strings.Join([]string{auditAnchorRepublishedTag, strconv.Itoa(tr.Seq), d, c.auditAnchorRepublishedMAC(tr.Seq, d)}, auditVerifyStateSep)
}

// auditAnchorRepublishedDescription names the transition record by digest;
// auditAnchorRepublished matches on it.
func auditAnchorRepublishedDescription(tr *auditKeyTransition) string {
	return fmt.Sprintf("audit anchor published under the checkpoint key %q after key transition #%d (record %s): from now on an anchor directory holding only anchors under %q reads BROKEN (ADR-127 B4)",
		tr.NewKID, tr.Seq, tr.digest(), tr.OldKID)
}

// auditAnchorRepublished reports whether an anchor under the current key has
// been published after the transition tr (the row authenticates for tr, or the
// trail holds the event naming tr). An error is returned, never read as
// either answer.
func (c *KeyorixCore) auditAnchorRepublished(ctx context.Context, tr *auditKeyTransition) (bool, error) {
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditAnchorRepublishedKey)
	if err != nil {
		return false, err
	}
	if ok && hmac.Equal([]byte(val), []byte(c.encodeAuditAnchorRepublished(tr))) {
		return true, nil
	}
	return c.auditAnchorRepublishedEventExists(ctx, tr)
}

// recordAuditAnchorRepublished closes the replaced-key window once the
// directory holds an anchor under the current key (read authentic, or
// published by this process) and a completed transition moved to that key.
// It runs where writeAuditAnchorMarker runs, outside every lock. A failure is
// returned; the callers log it and retry at the next start or checkpoint
// (until then the window stays open, as before this record existed).
func (c *KeyorixCore) recordAuditAnchorRepublished(ctx context.Context) error {
	ap := c.auditAnchors
	if ap == nil {
		return nil
	}
	ap.mu.Lock()
	haveAnchor, done := ap.newest != nil || ap.published, ap.republishedFor
	ap.mu.Unlock()
	if !haveAnchor {
		return nil
	}
	tr, err := c.activeAuditKeyTransition(ctx)
	if err != nil {
		return fmt.Errorf("read the audit key transition record: %w", err)
	}
	if tr == nil || done == tr.digest() {
		return nil
	}
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditAnchorRepublishedKey)
	if err != nil {
		return fmt.Errorf("read %s: %w", auditAnchorRepublishedKey, err)
	}
	if want := c.encodeAuditAnchorRepublished(tr); !ok || !hmac.Equal([]byte(val), []byte(want)) {
		if err := c.storage.SetSystemMetadata(ctx, auditAnchorRepublishedKey, want); err != nil {
			return fmt.Errorf("write %s: %w", auditAnchorRepublishedKey, err)
		}
	}
	if found, err := c.auditAnchorRepublishedEventExists(ctx, tr); err != nil {
		return fmt.Errorf("search the audit trail for %s: %w", auditAnchorRepublishedEvent, err)
	} else if !found {
		if !c.writeAuditEventFull(ctx, auditAnchorRepublishedEvent, nil, nil, nil, "", auditAnchorRepublishedDescription(tr)) {
			return fmt.Errorf("the audit event %s was not written", auditAnchorRepublishedEvent)
		}
		log.Printf("audit anchor: published under %q after key transition #%d; anchors under %q no longer excuse a directory without this deployment's anchors", tr.NewKID, tr.Seq, tr.OldKID)
	}
	ap.mu.Lock()
	ap.republishedFor = tr.digest()
	ap.mu.Unlock()
	return nil
}

func (c *KeyorixCore) auditAnchorRepublishedEventExists(ctx context.Context, tr *auditKeyTransition) (bool, error) {
	ev := auditAnchorRepublishedEvent
	evs, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{Action: &ev, PageSize: 100, Count: storage.AuditCountNone})
	if err != nil {
		return false, err
	}
	want := auditAnchorRepublishedDescription(tr)
	for _, e := range evs {
		if e.Description == want {
			return true, nil
		}
	}
	return false, nil
}
