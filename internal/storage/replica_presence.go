package storage

// replica_presence.go — the PostgreSQL half of ADR-142 section 8 readiness:
// presence rows and the cluster cap (admission.ClusterCap, satisfied
// structurally so storage does not import admission). Every time is the
// database's now(), so replica clock skew cannot make a row look live or
// stale. SQLite has no cap: a SQLite server is single node by design and its
// readiness never reports overloaded.

import (
	"context"
	"fmt"

	"gorm.io/gorm"
)

const (
	// presenceLiveSeconds is ADR-142's live window: a presence row older than
	// this is not a live replica (admission.PresenceLiveWindow).
	presenceLiveSeconds = 15
	// presencePruneAfter removes the rows of replicas long gone.
	presencePruneAfter = "1 hour"
)

// ReplicaPresence is one replica's presence row and the cluster cap.
type ReplicaPresence struct {
	db *gorm.DB
	id string
}

// NewReplicaPresence returns the cluster cap for replicaID on db, or nil when
// db is not PostgreSQL. Callers must not store a nil result in an interface.
func NewReplicaPresence(db *gorm.DB, replicaID string) *ReplicaPresence {
	if db == nil || db.Dialector.Name() != "postgres" {
		return nil
	}
	return &ReplicaPresence{db: db, id: replicaID}
}

// ReplicaID is the row key this replica writes.
func (p *ReplicaPresence) ReplicaID() string { return p.id }

const upsertPresenceSQL = `INSERT INTO replica_presence (replica_id, last_seen, overloaded) VALUES (?, now(), ?)
ON CONFLICT (replica_id) DO UPDATE SET last_seen = EXCLUDED.last_seen, overloaded = EXCLUDED.overloaded`

const liveOthersSQL = `SELECT count(*) AS live, count(*) FILTER (WHERE overloaded) AS over FROM replica_presence
WHERE replica_id <> ? AND last_seen > now() - make_interval(secs => ?)`

type presenceCounts struct {
	Live int
	Over int
}

// Beat writes this replica's row (live now, with overloaded) and reports
// whether the cap holds for this replica being overloaded (capAllows on the
// live other rows), so an overloaded replica can leave once the cluster has
// shrunk under it. It takes no lock: a stale answer only ever makes a replica
// leave overloaded early. It also prunes rows of replicas gone for an hour.
func (p *ReplicaPresence) Beat(ctx context.Context, overloaded bool) (bool, error) {
	db := p.db.WithContext(ctx)
	if err := db.Exec(upsertPresenceSQL, p.id, overloaded).Error; err != nil {
		return false, fmt.Errorf("write presence row: %w", err)
	}
	var c presenceCounts
	if err := db.Raw(liveOthersSQL, p.id, presenceLiveSeconds).Scan(&c).Error; err != nil {
		return false, fmt.Errorf("count live replicas: %w", err)
	}
	if err := db.Exec("DELETE FROM replica_presence WHERE last_seen < now() - interval '" + presencePruneAfter + "'").Error; err != nil {
		return false, fmt.Errorf("prune presence rows: %w", err)
	}
	return capAllows(c.Live, c.Over), nil
}

// Leave deletes this replica's row, so a replica that stops (a rolling update,
// a scale-down) stops counting as live at once instead of for 15 s.
func (p *ReplicaPresence) Leave(ctx context.Context) error {
	if err := p.db.WithContext(ctx).Exec("DELETE FROM replica_presence WHERE replica_id = ?", p.id).Error; err != nil {
		return fmt.Errorf("remove presence row: %w", err)
	}
	return nil
}

// TryMarkOverloaded marks this replica overloaded only if at least one other
// replica is live and, with this one, fewer than half of the live replicas
// would be overloaded. The table lock serialises concurrent decisions, so two
// replicas deciding at once cannot both pass on the same count; it conflicts
// with itself and with the row writes of Beat, not with readers.
func (p *ReplicaPresence) TryMarkOverloaded(ctx context.Context) (bool, error) {
	allowed := false
	err := p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("LOCK TABLE replica_presence IN SHARE ROW EXCLUSIVE MODE").Error; err != nil {
			return fmt.Errorf("lock presence table: %w", err)
		}
		var c presenceCounts
		if err := tx.Raw(liveOthersSQL, p.id, presenceLiveSeconds).Scan(&c).Error; err != nil {
			return fmt.Errorf("count live replicas: %w", err)
		}
		if !capAllows(c.Live, c.Over) {
			return nil
		}
		if err := tx.Exec(upsertPresenceSQL, p.id, true).Error; err != nil {
			return fmt.Errorf("mark overloaded: %w", err)
		}
		allowed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return allowed, nil
}

// capAllows is ADR-142 section 8's cap: with this replica marked, fewer than
// half of the live replicas (the others plus this one) are overloaded, and
// this replica is never the only one.
func capAllows(liveOthers, overloadedOthers int) bool {
	return liveOthers >= 1 && (overloadedOthers+1)*2 < liveOthers+1
}
