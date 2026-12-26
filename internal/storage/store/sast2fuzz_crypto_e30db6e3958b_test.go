// sast2fuzz-derived harness (alert e30db6e3958b): CodeQL flagged
// auditEntryHashOver's SHA-256 use as go/weak-sensitive-data-hashing. The
// doc comment directly above the flagged `h.Write(tail)` line already
// explains why SHA-256 is the deliberately correct choice here (a
// tamper-evidence chain link, not credential storage/verification, where a
// slow password KDF would be a pointless regression) -- this is a
// documented false positive, not a gap, and the generic AEAD-round-trip
// oracle the generated skeleton proposed does not even apply (this is a
// one-way hash, not a cipher).
//
// The property that DOES matter for a hash-chain integrity link, and that
// CodeQL's rule says nothing about, is encoding injectivity: can two
// logically different inputs produce the same hash? auditEntryHashOver's
// raw (head, prevHash, tail) parameters are NOT fully self-delimiting on
// their own -- only prevHash carries an explicit length prefix; head and
// tail are concatenated with no boundary between them, so two different
// (head, tail) splits with the same total bytes do collide (confirmed:
// this harness's first revision fuzzed head directly and immediately found
// exactly that, e.g. 12 zero bytes of head + 6 zero bytes of tail hashing
// identically to 18 zero bytes of head + 0 bytes of tail -- a true but
// NOT exploitable property, since it requires an attacker-chosen head).
//
// The only real writer, auditEntryHashV3Parts, never gives an attacker
// that freedom: head is always the fixed 24-byte sequence
// len("keyorix-audit-v3")(8 bytes) + "keyorix-audit-v3" -- a constant, not
// derived from event data. So the oracle that actually matches the sink's
// real call shape fixes head to that constant and fuzzes only prevHash and
// tail, which is what every field inside tail (via auditEntryHashTail) is
// already individually length-prefixed to make safe.
//
// Reach:
//
//	go test ./internal/storage/store -run '^FuzzSASTCrypto_e30db6e3958b$/' -coverpkg=./internal/storage/store -coverprofile=FuzzSASTCrypto_e30db6e3958b.cover
//	go run ./tools/sast2fuzz/cmd/sast2fuzz classify -manifest MANIFEST.tsv -cover FuzzSASTCrypto_e30db6e3958b.cover -log fuzz.log
//
//sast2fuzz:beacon id=e30db6e3958b kind=crypto file=internal/storage/store/local_audit_chain.go line=252 rules=codeql:go/weak-sensitive-data-hashing
package store

import (
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
)

var sastCryptoE30db6e3958bMu sync.Mutex

// sastCryptoE30db6e3958bSeen maps a produced hash to the first (prevHash,
// tail) pair (as a stable string key) that produced it, with head held
// fixed at the real v3 constant.
var sastCryptoE30db6e3958bSeen = map[string]string{}

// realV3Head reproduces the one head value any writer ever passes to
// auditEntryHashOver today (see auditEntryHashV3Parts): a fixed 8-byte
// big-endian length prefix for auditHashV3Tag, then the tag itself. It
// references the package's own constant so this harness stays correct if
// the tag ever changes, rather than hardcoding a copy of it.
func realV3Head() []byte {
	head := binary.BigEndian.AppendUint64(nil, uint64(len(auditHashV3Tag)))
	return append(head, auditHashV3Tag...)
}

func FuzzSASTCrypto_e30db6e3958b(f *testing.F) {
	// Seeds: generic hostile shapes, not taken from any alert.
	f.Add("", []byte(nil))
	f.Add("", []byte{0})
	f.Add("x", []byte("y"))
	f.Add("abc", []byte(nil))
	f.Add("", []byte("abc"))
	// A realistic prevHash shape: 64 lowercase hex chars, as a real SHA-256
	// entry_hash column value would be.
	f.Add("0000000000000000000000000000000000000000000000000000000000000000", []byte("some-trailing-bytes"))
	// A boundary-shift pair: identical once concatenated WITHOUT a length
	// prefix on prevHash ("YZ"+"W" == "Y"+"ZW" == "YZW"), but distinguished
	// by the real length-prefixed encoding (len("YZ")=2 vs len("Y")=1 land
	// in different 8-byte fields). Exists so a future regression that drops
	// the length prefix is caught by replay alone, not only by luck of
	// random mutation; see the harness's own red-proof.
	f.Add("YZ", []byte("W"))
	f.Add("Y", []byte("ZW"))

	head := realV3Head()

	f.Fuzz(func(t *testing.T, prevHash string, tail []byte) {
		got := auditEntryHashOver(head, prevHash, tail)
		key := fmt.Sprintf("%x|%x", []byte(prevHash), tail)

		sastCryptoE30db6e3958bMu.Lock()
		prior, exists := sastCryptoE30db6e3958bSeen[got]
		if !exists {
			sastCryptoE30db6e3958bSeen[got] = key
		}
		sastCryptoE30db6e3958bMu.Unlock()

		if exists && prior != key {
			t.Fatalf("sast2fuzz-oracle alert=e30db6e3958b: with the real v3 head held fixed, distinct (prevHash,tail) pairs hash identically -- %q and %q both -> %s", prior, key, got)
		}
	})
}
