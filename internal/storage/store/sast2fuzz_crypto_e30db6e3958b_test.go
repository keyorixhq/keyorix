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
// No writer gives an attacker that freedom: head is never derived from
// event data. It is one of three fixed values -- nil for NULL-version (v2)
// rows (auditEntryHashParts), the 24-byte len("keyorix-audit-v3")(8 bytes)
// + "keyorix-audit-v3" for v3 rows (auditEntryHashV3Parts), and the same
// shape over "keyorix-audit-v4" for a segment's genesis row
// (computeAuditGenesisEntryHash). So the oracle picks head from those three
// values and fuzzes only prevHash and tail, which is what every field
// inside tail (via auditEntryHashTail) is already individually
// length-prefixed to make safe. It checks injectivity per head value; it
// does not check separation between versions.
//
// The oracle is stateless so every failure replays from its saved corpus
// file: it re-splits the same prevHash||tail bytes at a fuzzed boundary and
// asserts the hash changes. Dropping prevHash's length prefix makes any
// input whose split lands elsewhere collide.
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
	"testing"
)

// sastCryptoE30db6e3958bHeads are the head values writers pass to
// auditEntryHashOver (see the file comment). They reference the package's
// own tag constants so the harness stays correct if a tag ever changes.
func sastCryptoE30db6e3958bHeads() [][]byte {
	heads := [][]byte{nil}
	for _, tag := range []string{auditHashV3Tag, auditHashV4Tag} {
		head := binary.BigEndian.AppendUint64(nil, uint64(len(tag)))
		heads = append(heads, append(head, tag...))
	}
	return heads
}

func FuzzSASTCrypto_e30db6e3958b(f *testing.F) {
	// Seeds: generic hostile shapes, not taken from any alert.
	f.Add("", []byte(nil), uint16(0), uint8(1))
	f.Add("", []byte{0}, uint16(1), uint8(1))
	f.Add("x", []byte("y"), uint16(0), uint8(0))
	f.Add("abc", []byte(nil), uint16(0), uint8(1))
	f.Add("", []byte("abc"), uint16(3), uint8(2))
	// A realistic prevHash shape: 64 lowercase hex chars, as a real SHA-256
	// entry_hash column value would be.
	f.Add("0000000000000000000000000000000000000000000000000000000000000000", []byte("some-trailing-bytes"), uint16(70), uint8(1))
	// A boundary-shift pair: identical once concatenated WITHOUT a length
	// prefix on prevHash ("YZ"+"W" == "Y"+"ZW" == "YZW"), but distinguished
	// by the real length-prefixed encoding (len("YZ")=2 vs len("Y")=1 land
	// in different 8-byte fields). Exists so a future regression that drops
	// the length prefix is caught by replay alone, not only by luck of
	// random mutation.
	f.Add("YZ", []byte("W"), uint16(1), uint8(1))
	f.Add("Y", []byte("ZW"), uint16(2), uint8(2))

	heads := sastCryptoE30db6e3958bHeads()

	f.Fuzz(func(t *testing.T, prevHash string, tail []byte, split uint16, headSel uint8) {
		head := heads[int(headSel)%len(heads)]
		got := auditEntryHashOver(head, prevHash, tail)
		joined := append([]byte(prevHash), tail...)
		i := int(split) % (len(joined) + 1)
		if i == len(prevHash) {
			return
		}
		if other := auditEntryHashOver(head, string(joined[:i]), joined[i:]); other == got {
			t.Fatalf("sast2fuzz-oracle alert=e30db6e3958b: head %x, boundary shift %d->%d of the same bytes %x hashes identically: %s", head, len(prevHash), i, joined, got)
		}
	})
}
