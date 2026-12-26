package auditverify

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"strconv"
)

// The audit row hash version registry (ADR-029, amendment "hash version 3"),
// reimplemented independently of internal/storage/store's
// audit_chain_hash_version.go and pinned to it by a golden vector and the
// differential test:
//
//	NULL       legacy row: the v2 TLV, else the pre-#1452 encoding (trial)
//	1, 2       reserved, never written: BROKEN
//	3          v3: tag "keyorix-audit-v3", prev_hash, the v2 fields, machine_identity_id
//	4          segment genesis (ADR-134 §5.2): tag "keyorix-audit-v4", the v3
//	           input, then the segment number and the restart record digest;
//	           valid only as the genesis row a segment restart record names
//	           (restart.go), BROKEN anywhere else
//	any other  BROKEN
//
// Once a row with a non-NULL version appears in id order, a later NULL row is
// BROKEN.

// HashVersionV3 is hash version 3.
const HashVersionV3 = 3

// HashVersionGenesis is hash version 4, the genesis row of a chain segment.
const HashVersionGenesis = 4

// hashV3Tag is the domain tag of version 3, the first TLV field of its input.
const hashV3Tag = "keyorix-audit-v3"

// hashV4Tag is the domain tag of version 4 (ADR-134 §5.2).
const hashV4Tag = "keyorix-audit-v4"

// segmentDomain is the domain of the genesis prev_hash derivation.
const segmentDomain = "keyorix-audit-segment"

// computeEntryHashV3 is the version 3 entry hash: SHA-256 over the
// length-prefixed tag, the length-prefixed prevHash, the v2 fields in their
// order and form, and machine_identity_id as a 9-byte field (presence byte,
// then the value as a big-endian uint64; zeros when NULL).
func computeEntryHashV3(e *AuditEventRow, prevHash string) string {
	return hex.EncodeToString(entryHashV3Input(hashV3Tag, e, prevHash).Sum(nil))
}

// entryHashV3Input feeds tag and the v3 input of e into a fresh SHA-256.
func entryHashV3Input(tag string, e *AuditEventRow, prevHash string) hash.Hash {
	h := sha256.New()
	var lenBuf [8]byte
	write := func(b []byte) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		h.Write(lenBuf[:])
		h.Write(b)
	}
	write([]byte(tag))
	write([]byte(prevHash))
	for _, f := range v2HashFields(e) {
		write([]byte(f))
	}
	var mid [9]byte
	if e.MachineIdentityID != nil {
		mid[0] = 1
		binary.BigEndian.PutUint64(mid[1:], *e.MachineIdentityID)
	}
	write(mid[:])
	return h
}

// ComputeGenesisEntryHash is the version 4 entry hash of a segment's genesis
// row: the v3 input under the tag "keyorix-audit-v4", followed by two more
// length-prefixed fields, the segment number in decimal and the hex digest of
// the segment restart record that opens it. The two are not columns, so the
// row alone cannot be rehashed: ComputeEntryHash returns "" for version 4.
func ComputeGenesisEntryHash(e *AuditEventRow, prevHash string, segment int, recordDigest string) string {
	h := entryHashV3Input(hashV4Tag, e, prevHash)
	var lenBuf [8]byte
	for _, f := range []string{strconv.Itoa(segment), recordDigest} {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(f)))
		h.Write(lenBuf[:])
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GenesisPrevHash is the prev_hash of segment's genesis row (ADR-134 §5.2):
// the lowercase hex SHA-256 of u64be(21) || "keyorix-audit-segment" ||
// u64be(len(d)) || d || u64be(len(s)) || s || u64be(64) || r, with d the
// deployment id, s the segment number in decimal and r the record's hex
// digest. The new segment hangs off its record, not off the closed tail.
func GenesisPrevHash(deploymentID string, segment int, recordDigest string) string {
	h := sha256.New()
	var lenBuf [8]byte
	for _, f := range []string{segmentDomain, deploymentID, strconv.Itoa(segment), recordDigest} {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(f)))
		h.Write(lenBuf[:])
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// hashVersionWalk applies the registry's per-row rules to rows visited in id
// order. versioned is set once a row with a non-NULL version was accepted.
type hashVersionWalk struct{ versioned bool }

// check returns why e breaks the registry's rules, or "" when it does not.
// Called for every chained row before its hash is recomputed.
func (w *hashVersionWalk) check(e *AuditEventRow) string {
	if e.HashVersion == nil {
		if w.versioned {
			return fmt.Sprintf("event #%d has no hash_version after an earlier row carried one: every row after the "+
				"first versioned row is versioned, so this row was written by an older server or its version was removed", e.ID)
		}
		return ""
	}
	if *e.HashVersion == HashVersionGenesis {
		return fmt.Sprintf("event #%d carries hash_version 4 (a segment genesis row), but no authenticated segment restart record "+
			"names it as the genesis of its segment", e.ID)
	}
	if *e.HashVersion != HashVersionV3 {
		return fmt.Sprintf("event #%d carries hash_version %d, which is not a known version (known: none, 3, 4 for a segment genesis)", e.ID, *e.HashVersion)
	}
	w.versioned = true
	return ""
}
