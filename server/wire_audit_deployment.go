package main

import (
	"context"
	"fmt"
	"log"
)

// wireAuditDeployment binds the audit trail to this deployment's id (#5291,
// ADR-127): on the first start after the upgrade it mints the id, the in-chain
// marker and the re-signed artifacts in one transaction; on every later start,
// and on every replica, it loads the stored id (core.BindAuditDeployment). It
// runs after wireSecretEncryption (the checkpoint key and the key transition)
// and wireAuditHighWaterWitness, so the mint's high-water mark reaches the
// witness file, and before wireAuditAnchorPublication, so the catch-up anchor
// is published under the id. A refused mint leaves the trail unbound and the
// server starts; only a storage failure stops the boot.
func wireAuditDeployment(cw *coreWiring) error {
	b, err := cw.core.BindAuditDeployment(context.Background())
	if err != nil {
		return fmt.Errorf("audit deployment binding: %w", err)
	}
	if b.Fingerprint != "" && !b.Minted {
		log.Printf("audit trail bound to deployment %s", b.Fingerprint)
	}
	return nil
}
