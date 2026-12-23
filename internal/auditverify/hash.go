package auditverify

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
)

// GenesisHash is the prev_hash of the first chained event — a fixed,
// visibly non-real 64-hex-char constant so the chain has a deterministic
// anchor. Must byte-for-byte match internal/storage/store's own
// auditGenesisHash; a differential test elsewhere in this module asserts
// that.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

func auditRowUintPtr(p *uint64) string {
	if p == nil {
		return ""
	}
	return strconv.FormatUint(*p, 10)
}

func auditRowBoolPtr(p *bool) string {
	if p == nil {
		return ""
	}
	return strconv.FormatBool(*p)
}

// ComputeEntryHash re-derives an audit row's entry_hash under the encoding
// its hash_version names (hash_version.go): the v2 TLV for a NULL version, v3
// for 3, and "" for any other value, which equals no stored entry_hash of a
// chained row. Independent reimplementation of internal/storage/store's
// unexported computeAuditEntryHash, verified byte-identical over shared
// fixtures by this module's differential and golden tests.
func ComputeEntryHash(e *AuditEventRow, prevHash string) string {
	if e.HashVersion == nil {
		return computeEntryHashV2(e, prevHash)
	}
	if *e.HashVersion == HashVersionV3 {
		return computeEntryHashV3(e, prevHash)
	}
	return ""
}

// computeEntryHashV2 is the length-prefixed (post-#1452) encoding of a NULL
// hash_version row: SHA256 over prevHash and each v2 field, each preceded by
// its own big-endian uint64 byte length. It does not hash MachineIdentityID,
// exactly as the store's v2 encoder does not.
func computeEntryHashV2(e *AuditEventRow, prevHash string) string {
	h := sha256.New()
	var lenBuf [8]byte
	write := func(s string) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		h.Write(lenBuf[:])
		h.Write([]byte(s))
	}

	write(prevHash)
	for _, f := range v2HashFields(e) {
		write(f)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// v2HashFields are the 13 fields the v2 encoding hashes after prevHash, in
// chain order and in their encoded form. Version 3 hashes the same list.
func v2HashFields(e *AuditEventRow) [13]string {
	return [13]string{
		e.EventType,
		auditRowUintPtr(e.UserID),
		auditRowUintPtr(e.SecretNodeID),
		auditRowUintPtr(e.ProjectID),
		e.IPAddress,
		e.Description,
		auditRowBoolPtr(e.Success),
		strconv.FormatInt(e.EventTime.UnixMicro(), 10),
		e.Diff,
		auditRowUintPtr(e.ImpersonatedBy),
		auditRowUintPtr(e.ActingAs),
		strconv.FormatBool(e.Impersonation),
		e.ActorType,
	}
}

// ComputeEntryHashPre1452 reproduces the entry-hash derivation exactly as it
// stood immediately before commit 8425f9dc (#1452): each field NUL-
// terminated (not length-prefixed), in the same field order the current
// encoding still uses. Verbatim duplication of
// internal/storage/store.ComputeAuditEntryHashPre1452 — see that function's
// own doc comment for why it must never change. Needed here so an offline
// verifier run against a deployment that has not yet run the one-time
// re-encoding (the common case, not a corner case) can tell a legitimately
// old-encoded row from a tampered one, exactly as the online code does.
func ComputeEntryHashPre1452(e *AuditEventRow, prevHash string) string {
	h := sha256.New()
	write := func(s string) {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}

	write(prevHash)
	write(e.EventType)
	write(auditRowUintPtr(e.UserID))
	write(auditRowUintPtr(e.SecretNodeID))
	write(auditRowUintPtr(e.ProjectID))
	write(e.IPAddress)
	write(e.Description)
	write(auditRowBoolPtr(e.Success))
	write(strconv.FormatInt(e.EventTime.UnixMicro(), 10))
	write(e.Diff)
	write(auditRowUintPtr(e.ImpersonatedBy))
	write(auditRowUintPtr(e.ActingAs))
	write(strconv.FormatBool(e.Impersonation))
	write(e.ActorType)
	return hex.EncodeToString(h.Sum(nil))
}

// EntryHashMatchesAnyKnownEncoding reports whether e's stored EntryHash is
// what the encoding its hash_version names derives from e's own contents and
// stored PrevHash, or, for a NULL version only, what the pre-#1452 encoding
// derives. Mirrors internal/storage/store.auditEntryHashMatchesAnyKnownEncoding
// — see its doc comment for why "either" is deliberate and not a weakening.
func EntryHashMatchesAnyKnownEncoding(e *AuditEventRow) bool {
	if ComputeEntryHash(e, e.PrevHash) == e.EntryHash {
		return true
	}
	return e.HashVersion == nil && ComputeEntryHashPre1452(e, e.PrevHash) == e.EntryHash
}
