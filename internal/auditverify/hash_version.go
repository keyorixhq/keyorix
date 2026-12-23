package auditverify

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// The audit row hash version registry (ADR-029, amendment "hash version 3"),
// reimplemented independently of internal/storage/store's
// audit_chain_hash_version.go and pinned to it by a golden vector and the
// differential test:
//
//	NULL       legacy row: the v2 TLV, else the pre-#1452 encoding (trial)
//	1, 2       reserved, never written: BROKEN
//	3          v3: tag "keyorix-audit-v3", prev_hash, the v2 fields, machine_identity_id
//	4          segment genesis (ADR-134 §5.2): not built yet, BROKEN here
//	any other  BROKEN
//
// Once a row with a non-NULL version appears in id order, a later NULL row is
// BROKEN.

// HashVersionV3 is hash version 3.
const HashVersionV3 = 3

// hashV3Tag is the domain tag of version 3, the first TLV field of its input.
const hashV3Tag = "keyorix-audit-v3"

// computeEntryHashV3 is the version 3 entry hash: SHA-256 over the
// length-prefixed tag, the length-prefixed prevHash, the v2 fields in their
// order and form, and machine_identity_id as a 9-byte field (presence byte,
// then the value as a big-endian uint64; zeros when NULL).
func computeEntryHashV3(e *AuditEventRow, prevHash string) string {
	h := sha256.New()
	var lenBuf [8]byte
	write := func(b []byte) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		h.Write(lenBuf[:])
		h.Write(b)
	}
	write([]byte(hashV3Tag))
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
	if *e.HashVersion != HashVersionV3 {
		return fmt.Sprintf("event #%d carries hash_version %d, which is not a known version (known: none, 3)", e.ID, *e.HashVersion)
	}
	w.versioned = true
	return ""
}
