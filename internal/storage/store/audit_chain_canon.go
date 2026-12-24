// audit_chain_canon.go — canonical row bytes v1 and rows_digest (ADR-134
// §5.1), the commitment a segment restart record makes to every column of
// every row of the closed segment.
//
// auditverify carries an independent copy (internal/auditverify/canon.go);
// TestCanonRowV1_CoversEveryColumn pins the two byte for byte and lists the
// model's columns by reflection, so a column added to audit_events fails
// there until the canon version is bumped.
package store

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"strconv"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditCanonVersion is the `canon` field of a restart record.
const auditCanonVersion = 1

// auditRowsDomain is the domain tag of rows_digest.
const auditRowsDomain = "keyorix-audit-rows-v1"

// auditCanonColumns is every audit_events column in canonical order.
var auditCanonColumns = [...]string{
	"id", "event_type", "user_id", "secret_node_id", "project_id", "ip_address", "description",
	"success", "event_time", "diff", "impersonated_by", "acting_as", "impersonation", "actor_type",
	"machine_identity_id", "request_id", "prev_hash", "entry_hash", "hash_version",
}

// auditCanonNulls has bit i set when auditCanonColumns[i] is a column the
// model holds as a plain value (text, event_time, impersonation) but the row
// stores as NULL. The model reads such a NULL as its zero value, so a reader
// that commits to a row must scan presence itself and pass it here.
type auditCanonNulls uint32

// auditCanonRowV1 is u64be(len(row)) || row, where row is every column of
// auditCanonColumns as u64be(1 + len(value)) || presence || value: presence
// 0x00 for NULL with no value bytes, 0x01 for a set value; values in the v2
// TLV text form (decimal, true/false, event_time as Unix microseconds,
// strings as stored).
func auditCanonRowV1(e *models.AuditEvent, nulls auditCanonNulls) []byte {
	var row []byte
	field := func(i int, set bool, v string) {
		if !set || nulls&(1<<i) != 0 {
			row = binary.BigEndian.AppendUint64(row, 1)
			row = append(row, 0)
			return
		}
		row = binary.BigEndian.AppendUint64(row, uint64(1+len(v)))
		row = append(row, 1)
		row = append(row, v...)
	}
	u := func(i int, p *uint) {
		if p == nil {
			field(i, false, "")
			return
		}
		field(i, true, strconv.FormatUint(uint64(*p), 10))
	}
	field(0, true, strconv.FormatUint(uint64(e.ID), 10))
	field(1, true, e.EventType)
	u(2, e.UserID)
	u(3, e.SecretNodeID)
	u(4, e.ProjectID)
	field(5, true, e.IPAddress)
	field(6, true, e.Description)
	if e.Success == nil {
		field(7, false, "")
	} else {
		field(7, true, strconv.FormatBool(*e.Success))
	}
	field(8, true, strconv.FormatInt(e.EventTime.UnixMicro(), 10))
	field(9, true, e.Diff)
	u(10, e.ImpersonatedBy)
	u(11, e.ActingAs)
	field(12, true, strconv.FormatBool(e.Impersonation))
	field(13, true, e.ActorType)
	u(14, e.MachineIdentityID)
	if e.RequestID == nil {
		field(15, false, "")
	} else {
		field(15, true, *e.RequestID)
	}
	field(16, true, e.PrevHash)
	field(17, true, e.EntryHash)
	if e.HashVersion == nil {
		field(18, false, "")
	} else {
		field(18, true, strconv.FormatInt(int64(*e.HashVersion), 10))
	}
	return append(binary.BigEndian.AppendUint64(nil, uint64(len(row))), row...)
}

// auditRowsDigest accumulates rows_digest = SHA-256(u64be(21) ||
// "keyorix-audit-rows-v1" || row_1 || ... || row_n), rows fed in id order.
type auditRowsDigest struct{ h hash.Hash }

func newAuditRowsDigest() *auditRowsDigest {
	h := sha256.New()
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(auditRowsDomain))))
	h.Write([]byte(auditRowsDomain))
	return &auditRowsDigest{h: h}
}

func (d *auditRowsDigest) add(e *models.AuditEvent, nulls auditCanonNulls) {
	d.h.Write(auditCanonRowV1(e, nulls))
}

func (d *auditRowsDigest) sum() string { return hex.EncodeToString(d.h.Sum(nil)) }
