package auditverify

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"strconv"
)

// CanonVersion is the version of the canonical row bytes below, the `canon`
// field of a segment restart record (ADR-134 §5.1).
const CanonVersion = 1

// rowsDomain is the domain tag of rows_digest.
const rowsDomain = "keyorix-audit-rows-v1"

// canonColumns is every audit_events column, in the order canonical row bytes
// v1 encode them. A column added to audit_events needs a new canon version:
// TestCanonRowV1_CoversEveryColumn lists the model's columns by reflection
// and fails until it is done. The store carries an independent copy
// (internal/storage/store/audit_chain_canon.go), pinned byte for byte.
var canonColumns = [...]string{
	"id", "event_type", "user_id", "secret_node_id", "project_id", "ip_address", "description",
	"success", "event_time", "diff", "impersonated_by", "acting_as", "impersonation", "actor_type",
	"machine_identity_id", "request_id", "prev_hash", "entry_hash", "hash_version",
}

// canonColumnIndex is the position of column in canonColumns.
func canonColumnIndex(column string) int {
	for i, c := range canonColumns {
		if c == column {
			return i
		}
	}
	panic("auditverify: no canonical column " + column)
}

// canonRowV1 is the canonical bytes of e (ADR-134 §5.1): u64be(len(row)) ||
// row, where row is every column of canonColumns as u64be(1 + len(value)) ||
// presence || value. presence is 0x00 for NULL, with no value bytes, and 0x01
// for a set value; the value is text in the form the v2 TLV uses (decimal
// integers, true/false, event_time as Unix microseconds, strings as stored).
func canonRowV1(e *AuditEventRow) []byte {
	var row []byte
	field := func(i int, set bool, v string) {
		if !set || e.nulls&(1<<i) != 0 {
			row = binary.BigEndian.AppendUint64(row, 1)
			row = append(row, 0)
			return
		}
		row = binary.BigEndian.AppendUint64(row, uint64(1+len(v)))
		row = append(row, 1)
		row = append(row, v...)
	}
	u := func(i int, p *uint64) {
		if p == nil {
			field(i, false, "")
			return
		}
		field(i, true, strconv.FormatUint(*p, 10))
	}
	field(0, true, strconv.FormatUint(e.ID, 10))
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
		field(18, true, strconv.FormatInt(*e.HashVersion, 10))
	}
	return append(binary.BigEndian.AppendUint64(nil, uint64(len(row))), row...)
}

// rowsDigest accumulates rows_digest = SHA-256(u64be(21) ||
// "keyorix-audit-rows-v1" || row_1 || ... || row_n) over rows fed in id order.
type rowsDigest struct {
	h    hash.Hash
	rows int64
}

func newRowsDigest() *rowsDigest {
	h := sha256.New()
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(rowsDomain))))
	h.Write([]byte(rowsDomain))
	return &rowsDigest{h: h}
}

func (d *rowsDigest) add(e *AuditEventRow) {
	d.h.Write(canonRowV1(e))
	d.rows++
}

func (d *rowsDigest) sum() string { return hex.EncodeToString(d.h.Sum(nil)) }

// RowsDigest is rows_digest over rows, which must be in id order.
func RowsDigest(rows []*AuditEventRow) string {
	d := newRowsDigest()
	for _, e := range rows {
		d.add(e)
	}
	return d.sum()
}
