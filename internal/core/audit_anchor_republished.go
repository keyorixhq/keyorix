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

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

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
