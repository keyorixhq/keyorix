package core

import (
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The replica registry (#6330). Every server process heartbeats one server_replicas
// row; the audit purge reads it and refuses while another live replica runs an
// older build, because the retention anchor a newer build writes (the v4p form,
// audit_retention.go) is not parseable by an older one and would break the chain
// it verifies.
//
// A replica is live when its last heartbeat is within replicaLiveTTL of the
// database clock. The limit of the mechanism: a replica built before the registry
// existed never heartbeats and is invisible here (docs/upgrading.d/replica-registry.md).
const (
	// ReplicaHeartbeatInterval is how often a server refreshes its row.
	ReplicaHeartbeatInterval = 15 * time.Second
	// replicaLiveTTL is how long a silent replica still counts as running: four
	// missed heartbeats. A stopped older replica therefore keeps refusing a purge
	// for at most this long.
	replicaLiveTTL = 4 * ReplicaHeartbeatInterval
)

// ReplicaIdentity is what this process tells the registry about itself.
type ReplicaIdentity struct {
	// ID is unique per process start (a random value), so a restarted replica is a
	// new row and the old one ages out.
	ID           string
	BuildVersion string
	SchemaEpoch  int
}

// SetReplicaIdentity enables the registry for this core: the heartbeat writes it
// and the audit purge checks the others against it. A core without an identity
// (tests, offline tools) neither registers nor checks.
func (c *KeyorixCore) SetReplicaIdentity(id ReplicaIdentity) {
	c.replicaIdentity = &id
	c.replicaStartedAt = time.Time{}
}

// RecordReplicaHeartbeat upserts this replica's registry row, stamped with the
// database clock where there is one (RetentionNow), so that replica clock skew
// cannot make a live replica look stale or a stale one live. A no-op without an
// identity.
func (c *KeyorixCore) RecordReplicaHeartbeat(ctx context.Context) error {
	id := c.replicaIdentity
	if id == nil {
		return nil
	}
	now, err := c.RetentionNow(ctx)
	if err != nil {
		return fmt.Errorf("replica heartbeat: %w", err)
	}
	c.replicaMu.Lock()
	if c.replicaStartedAt.IsZero() {
		c.replicaStartedAt = now
	}
	started := c.replicaStartedAt
	c.replicaMu.Unlock()
	return c.storage.RecordServerReplicaHeartbeat(ctx, &models.ServerReplica{
		ReplicaID:     id.ID,
		BuildVersion:  id.BuildVersion,
		SchemaEpoch:   id.SchemaEpoch,
		StartedAt:     started,
		LastHeartbeat: now,
	})
}

// replicaOlderThan reports whether other runs an older build than self. A lower
// schema epoch is older. At the same epoch two release tags compare as semantic
// versions; anything else that differs (a dev build, a commit-built binary) cannot
// be ordered, so it counts as older: the purge is refused rather than guessed.
func replicaOlderThan(other models.ServerReplica, self ReplicaIdentity) bool {
	if other.SchemaEpoch != self.SchemaEpoch {
		return other.SchemaEpoch < self.SchemaEpoch
	}
	if other.BuildVersion == self.BuildVersion {
		return false
	}
	if semver.IsValid(other.BuildVersion) && semver.IsValid(self.BuildVersion) {
		return semver.Compare(other.BuildVersion, self.BuildVersion) < 0
	}
	return true
}

// refuseWhileOlderReplicaLive is an entry check of the audit purge: while another
// live replica runs an older build it returns ErrOlderReplicaLive, naming it, and
// the purge writes nothing. A registry that cannot be read refuses too (fail
// closed): a purge that cannot tell whether an older replica is running does not
// run. Nothing is checked on a core without a replica identity.
func (c *KeyorixCore) refuseWhileOlderReplicaLive(ctx context.Context, op string) error {
	self := c.replicaIdentity
	if self == nil {
		return nil
	}
	now, err := c.RetentionNow(ctx)
	if err != nil {
		return fmt.Errorf("%s refused: cannot read the replica registry: %w", op, err)
	}
	rows, err := c.storage.ListServerReplicasSeenSince(ctx, now.Add(-replicaLiveTTL))
	if err != nil {
		return fmt.Errorf("%s refused: cannot read the replica registry: %w", op, err)
	}
	var older []string
	for _, r := range rows {
		if r.ReplicaID == self.ID || !replicaOlderThan(r, *self) {
			continue
		}
		older = append(older, fmt.Sprintf("%s (build %s, schema epoch %d, last seen %s)",
			r.ReplicaID, r.BuildVersion, r.SchemaEpoch, r.LastHeartbeat.UTC().Format(time.RFC3339)))
	}
	if len(older) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s refused: %s older than this replica (build %s, schema epoch %d); "+
		"stop or upgrade it, then retry once it has been silent for %s",
		ErrOlderReplicaLive, op, strings.Join(older, ", "), self.BuildVersion, self.SchemaEpoch, replicaLiveTTL)
}
