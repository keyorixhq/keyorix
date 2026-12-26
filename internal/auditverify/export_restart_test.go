package auditverify

// Test-only views of canon.go for the external test package.
var CanonColumns = canonColumns[:]

func CanonRowV1(e *AuditEventRow) []byte { return canonRowV1(e) }

// SetNullColumns marks columns of e as stored NULL, the way scanAuditEventRow
// does for a NULL text, event_time or impersonation column.
func SetNullColumns(e *AuditEventRow, columns ...string) {
	for _, c := range columns {
		e.nulls |= 1 << canonColumnIndex(c)
	}
}
