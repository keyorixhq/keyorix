package core

import (
	"context"
	"fmt"
	"log"
)

// ADR-127 A1.4: turning anchor publication on for a trail that already
// exists. The first start with audit.anchor_publication.dir publishes the
// anchor of the newest checkpoint (the catch-up, A1.2) and writes the marker
// event; from then on a directory without anchors is evidence (BROKEN), not
// a fresh install. A second start finds both and writes neither again.

// StartAuditAnchorPublication runs once at server start, after
// SetAuditAnchorPublisher (the watermark seed ran before the publisher was
// wired, so the directory is read here). An error refuses the start: the
// trail could not be searched for the marker, or the marker could not be
// written. A catch-up the directory refuses (not writable) is not an error:
// it is logged and counted like any publication failure, and the marker
// waits for the first anchor.
func (c *KeyorixCore) StartAuditAnchorPublication(ctx context.Context) error {
	ap := c.auditAnchors
	if ap == nil || !c.AuditCheckpointsAvailable() {
		return nil
	}
	c.readAuditAnchorDir(ctx)
	if broken, _ := c.auditAnchorVerdict(); broken != "" {
		return nil // reported BROKEN; publishAuditAnchor keeps the directory as found
	}
	if _, published, err := c.PublishAuditAnchorCatchUp(ctx); err != nil {
		return fmt.Errorf("audit anchor catch-up: %w", err)
	} else if published {
		c.readAuditAnchorDir(ctx)
	}
	if err := c.recordAuditAnchorRepublished(ctx); err != nil {
		log.Printf("SECURITY: audit anchor: %v (retried at the next checkpoint)", err)
	}
	return c.writeAuditAnchorMarker(ctx)
}

// writeAuditAnchorMarker writes the marker event once the directory holds an
// anchor this trail authenticates, unless the trail already holds one. Never
// before: a marker in front of an empty directory would read BROKEN on the
// next start. With no checkpoint yet it waits for the first published one
// (WriteAuditCheckpoint calls it again).
func (c *KeyorixCore) writeAuditAnchorMarker(ctx context.Context) error {
	ap := c.auditAnchors
	if ap == nil {
		return nil
	}
	ap.mu.Lock()
	done, haveAnchor := ap.markerWritten, ap.newest != nil || ap.published
	ap.mu.Unlock()
	if done || !haveAnchor {
		return nil
	}
	id, err := c.auditAnchorMarkerID(ctx)
	if err != nil {
		return fmt.Errorf("search the audit trail for %s: %w", auditAnchorPublicationMarkerEvent, err)
	}
	if id == 0 {
		if !c.writeAuditEventFull(ctx, auditAnchorPublicationMarkerEvent, nil, nil, nil, "",
			fmt.Sprintf("audit anchor publication enabled: each signed checkpoint is published to %s; from now on that directory without anchors reads BROKEN (ADR-127 A1.4)", ap.pub.Dir())) {
			return fmt.Errorf("the audit event %s was not written", auditAnchorPublicationMarkerEvent)
		}
		log.Printf("audit anchor: publication to %s enabled; %s recorded in the audit trail", ap.pub.Dir(), auditAnchorPublicationMarkerEvent)
	}
	ap.mu.Lock()
	ap.markerWritten = true
	ap.mu.Unlock()
	return nil
}

// writeAuditAnchorMarkerAfterCheckpoint is writeAuditAnchorMarker after a
// checkpoint write: a failure is logged and retried at the next one, never
// returned (A1.2: publication never fails the checkpoint). It runs after
// WriteAuditCheckpoint and WriteAuditCheckpointIncremental (the scheduler),
// outside the checkpoint lock. A checkpoint written by a key transition or a
// seal repair leaves the marker to the next of these or to the next start.
func (c *KeyorixCore) writeAuditAnchorMarkerAfterCheckpoint(ctx context.Context) {
	if err := c.writeAuditAnchorMarker(ctx); err != nil {
		log.Printf("SECURITY: audit anchor: %v (retried after the next checkpoint)", err)
	}
	if err := c.recordAuditAnchorRepublished(ctx); err != nil {
		log.Printf("SECURITY: audit anchor: %v (retried after the next checkpoint)", err)
	}
}
