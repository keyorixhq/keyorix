package auditverify

import "time"

// AuditEventRow is this package's own, independent representation of an
// audit_events row — deliberately not internal/storage/models.AuditEvent
// (see doc.go). Field types mirror the wire/storage shape closely enough
// that DecodeAuditEventRow can be driven directly off a database/sql Scan,
// but nothing here imports the server's model package.
type AuditEventRow struct {
	ID             uint64
	EventType      string
	UserID         *uint64
	SecretNodeID   *uint64
	ProjectID      *uint64
	IPAddress      string
	Description    string
	Success        *bool
	EventTime      time.Time
	Diff           string
	ImpersonatedBy *uint64
	ActingAs       *uint64
	Impersonation  bool
	ActorType      string
	PrevHash       string
	EntryHash      string

	// MachineIdentityID is hashed from hash version 3 on; HashVersion is the
	// row's audit_events.hash_version, read as stored (any value, NULL = nil)
	// so the walk, not the decoder, judges it (hash_version.go). Both read nil
	// from a database whose schema predates the column.
	MachineIdentityID *uint64
	HashVersion       *int64

	// RequestID is audit_events.request_id: advisory, never a hash input, but
	// a column, so canonical row bytes v1 (canon.go) cover it. nil for NULL or
	// a schema without the column.
	RequestID *string

	// nullColumn names the first non-nullable column (text, event_time,
	// impersonation) the row holds as NULL, read as its zero value; "" when
	// none. The server never writes NULL there into a row it hashes, so on a
	// chained row it is tamper evidence (walkChain); a legacy row from before
	// the chain began may carry it in columns added by later migrations.
	nullColumn string

	// nulls has bit i set when canonColumns[i] is a non-nullable column the
	// row holds as NULL (text, event_time, impersonation), so canonical row
	// bytes v1 record presence exactly; pointer fields carry their own.
	nulls uint32
}
