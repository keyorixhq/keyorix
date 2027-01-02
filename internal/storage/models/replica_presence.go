package models

import "time"

// ReplicaPresence is one running server's presence row for the ADR-142
// section 8 readiness cluster cap: each replica with the admission limit on
// rewrites its row every 5 s, and a row older than 15 s is not a live
// replica. Overloaded is set only inside the cap's transaction, which allows
// it while, with that replica, fewer than half of the live replicas are
// overloaded. Only PostgreSQL deployments write rows; the table exists on
// SQLite too so both dialects keep one schema.
type ReplicaPresence struct {
	// ReplicaID is the host name plus a random suffix chosen at start-up.
	ReplicaID  string    `gorm:"primaryKey;size:128" json:"replica_id"`
	LastSeen   time.Time `gorm:"not null;index" json:"last_seen"`
	Overloaded bool      `gorm:"not null;default:false" json:"overloaded"`
}

// TableName pins the table name (gorm would pluralise it).
func (ReplicaPresence) TableName() string { return "replica_presence" }
