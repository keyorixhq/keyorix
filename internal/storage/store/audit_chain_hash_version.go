// audit_chain_hash_version.go — the audit row hash version registry (ADR-029,
// amendment "hash version 3").
//
// audit_events.hash_version names the encoding a row's entry_hash was computed
// with. The registry:
//
//	NULL       legacy row: the v2 TLV, else the pre-#1452 encoding (trial)
//	1, 2       reserved, never written: BROKEN
//	3          v3: tag "keyorix-audit-v3", prev_hash, the v2 fields, machine_identity_id
//	4          segment genesis (ADR-134 §5.2): tag "keyorix-audit-v4", the v3
//	           input, then the segment number and the restart record digest
//	           (computeAuditGenesisEntryHash). Never written by the append path
//	           and BROKEN in this walk: only auditverify's segment-aware walk
//	           accepts it, at the genesis position a restart record names
//	any other  BROKEN
//
// Every version's prev_hash rule is the previous row's entry_hash (or the
// genesis constant, or the retention anchor). Once a row with a non-NULL
// version appears in id order, a later NULL row is BROKEN, so a writer cannot
// downgrade new rows. auditverify carries an independent copy of this registry
// (internal/auditverify/hash_version.go); the golden and differential tests
// pin the two byte for byte.
package store

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditHashVersionV3 is the hash version every append writes.
const auditHashVersionV3 int16 = 3

// auditHashV3Tag is the domain tag of version 3, the first TLV field of its input.
const auditHashV3Tag = "keyorix-audit-v3"

// auditHashVersionGenesis is hash version 4, a segment's genesis row.
const auditHashVersionGenesis int16 = 4

// auditHashV4Tag is the domain tag of version 4 (ADR-134 §5.2).
const auditHashV4Tag = "keyorix-audit-v4"

// auditSegmentDomain is the domain of the genesis prev_hash derivation.
const auditSegmentDomain = "keyorix-audit-segment"

// stampAuditHashVersion sets the version the row is hashed and stored with,
// replacing whatever the caller set: a writer never chooses it.
func stampAuditHashVersion(event *models.AuditEvent) {
	v := auditHashVersionV3
	event.HashVersion = &v
}

// StampAuditHashVersion is stampAuditHashVersion for tools that build chain rows
// outside the store (scripts/migrate/scalegen, test seeders): stamp, then hash
// with ComputeAuditEntryHash, so the row links on after rows the server wrote.
func StampAuditHashVersion(event *models.AuditEvent) {
	stampAuditHashVersion(event)
}

// auditEntryHashParts is the hash input of e around its prev_hash: head comes
// before the length-prefixed prev_hash, tail after it. ok is false for a
// version outside the registry, which has no encoding.
func auditEntryHashParts(e *models.AuditEvent) (head, tail []byte, ok bool) {
	if e.HashVersion == nil {
		return nil, auditEntryHashTail(e), true
	}
	if *e.HashVersion != auditHashVersionV3 {
		return nil, nil, false
	}
	head, tail = auditEntryHashV3Parts(auditHashV3Tag, e)
	return head, tail, true
}

// auditEntryHashV3Parts is the v3 hash input of e under tag, split around
// prev_hash like auditEntryHashParts.
func auditEntryHashV3Parts(tag string, e *models.AuditEvent) (head, tail []byte) {
	head = binary.BigEndian.AppendUint64(nil, uint64(len(tag)))
	head = append(head, tag...)
	tail = auditEntryHashTail(e)
	tail = binary.BigEndian.AppendUint64(tail, 9)
	var id uint64
	presence := byte(0)
	if e.MachineIdentityID != nil {
		presence, id = 1, uint64(*e.MachineIdentityID)
	}
	tail = append(tail, presence)
	tail = binary.BigEndian.AppendUint64(tail, id)
	return head, tail
}

// computeAuditGenesisEntryHash is the version 4 entry hash of a segment's
// genesis row: the v3 input under the tag "keyorix-audit-v4", then the
// segment number in decimal and the restart record's hex digest, each
// length-prefixed. Neither is a column, so auditEntryHashParts has no
// encoding for version 4; only the restart writer (AUDIT-RESTART-CMD-1)
// computes it, with both values in hand.
func computeAuditGenesisEntryHash(e *models.AuditEvent, prevHash string, segment int, recordDigest string) string {
	head, tail := auditEntryHashV3Parts(auditHashV4Tag, e)
	for _, f := range []string{strconv.Itoa(segment), recordDigest} {
		tail = binary.BigEndian.AppendUint64(tail, uint64(len(f)))
		tail = append(tail, f...)
	}
	return auditEntryHashOver(head, prevHash, tail)
}

// auditGenesisPrevHash is the prev_hash of segment's genesis row: the hex
// SHA-256 of u64be(21) || "keyorix-audit-segment" || u64be(len(d)) || d ||
// u64be(len(s)) || s || u64be(64) || r, with d the deployment id, s the
// segment in decimal and r the restart record's hex digest (ADR-134 §5.2).
func auditGenesisPrevHash(deploymentID string, segment int, recordDigest string) string {
	var b []byte
	for _, f := range []string{auditSegmentDomain, deploymentID, strconv.Itoa(segment), recordDigest} {
		b = binary.BigEndian.AppendUint64(b, uint64(len(f)))
		b = append(b, f...)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// auditHashVersionWalk applies the registry's per-row rules to rows visited in
// id order. versioned is set once a row with a non-NULL version was accepted.
type auditHashVersionWalk struct{ versioned bool }

// newAuditHashVersionWalk starts a walk after seed (nil from the chain start):
// a versioned seed means every later row must be versioned too.
func newAuditHashVersionWalk(seed *models.AuditEvent) *auditHashVersionWalk {
	return &auditHashVersionWalk{versioned: seed != nil && seed.HashVersion != nil}
}

// check returns why e breaks the registry's rules, or "" when it does not. It
// is called for every chained row before its hash is recomputed.
func (w *auditHashVersionWalk) check(e *models.AuditEvent) string {
	if e.HashVersion == nil {
		if w.versioned {
			return "hash_version is NULL on a row after a row with a hash version: rows after the first versioned row " +
				"are always versioned, so this row was written by an older server or its version was removed"
		}
		return ""
	}
	if *e.HashVersion == auditHashVersionGenesis {
		return "hash_version 4 (a segment genesis row) in the chain walk: segment restarts are verified only by " +
			"the offline verifier (admin verify-audit) until this server supports them, so the chain is not proven here"
	}
	if *e.HashVersion != auditHashVersionV3 {
		return fmt.Sprintf("hash_version %d is not a version this server writes or verifies (known: NULL, 3)", *e.HashVersion)
	}
	w.versioned = true
	return ""
}

// auditUnchainedVersionReason is the verdict for a row with a hash version but
// no entry_hash: the server writes a version only on a row it hashes.
func auditUnchainedVersionReason(e *models.AuditEvent) string {
	if e.HashVersion == nil {
		return ""
	}
	return fmt.Sprintf("hash_version %d on a row with no entry_hash: the server sets a version only on a row it hashes", *e.HashVersion)
}
