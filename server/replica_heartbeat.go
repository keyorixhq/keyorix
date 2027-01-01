package main

// replica_heartbeat.go — the replica registry's writer (#6330). Every server
// process registers itself in server_replicas at start and refreshes the row on a
// timer, so that the audit purge on any replica can see whether an older replica
// is still running and refuse while one is (internal/core/replica_registry.go).
// A replica that predates the registry never beats and is invisible to it
// (docs/upgrading.d/replica-registry.md).

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/version"
)

// maxReplicaHeartbeatTimeout bounds one write so a hung connection delays the
// next beat instead of stopping the loop.
const maxReplicaHeartbeatTimeout = 10 * time.Second

// newReplicaID is a random per-start id: a restarted process is a new row and
// the old one ages out of the registry's TTL.
func newReplicaID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// startReplicaHeartbeat gives the core its registry identity, records the first
// heartbeat before anything is served, and keeps beating until ctx is cancelled.
// A failed beat is logged and retried at the next tick; it never stops the server
// (a replica that cannot register is invisible to the others, which is why the
// failure is logged loudly, but refusing to serve would turn a registry outage
// into a full outage).
func startReplicaHeartbeat(ctx context.Context, coreService *core.KeyorixCore) {
	id, err := newReplicaID()
	if err != nil {
		log.Printf("WARNING: the replica registry is off: cannot create a replica id: %v", err)
		return
	}
	coreService.SetReplicaIdentity(core.ReplicaIdentity{
		ID:           id,
		BuildVersion: version.Version,
		SchemaEpoch:  appstorage.CurrentSchemaEpoch(),
	})
	beat := func() error {
		bctx, cancel := context.WithTimeout(ctx, maxReplicaHeartbeatTimeout)
		defer cancel()
		return coreService.RecordReplicaHeartbeat(bctx)
	}
	if err := beat(); err != nil {
		log.Printf("WARNING: could not register this replica (%s) in the replica registry: %v; retrying every %s. "+
			"Until it is registered, other replicas' audit purges cannot see that this one runs",
			id, err, core.ReplicaHeartbeatInterval)
	}
	go func() {
		t := time.NewTicker(core.ReplicaHeartbeatInterval)
		defer t.Stop()
		failures := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if err := beat(); err != nil {
				if ctx.Err() != nil {
					return
				}
				failures++
				log.Printf("WARNING: replica registry heartbeat failed (%d in a row): %v", failures, err)
				continue
			}
			if failures > 0 {
				log.Printf("Replica registry heartbeat recovered after %d failed attempt(s)", failures)
				failures = 0
			}
		}
	}()
}
