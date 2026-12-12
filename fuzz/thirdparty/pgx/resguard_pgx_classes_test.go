package pgxhostile

// resguard_pgx_classes_test.go: the hostile-seed-class half of the calibration-gap
// check (resguard.CheckHostileClasses) for the five pgx targets. REPORT-ONLY unless
// RESGUARD_CALGAP_ENFORCE=1. The classes are judged against each target's
// calibration corpus; the claimed-size seeds (pgxHostileClaims) are passed as the
// "verified" set, which are checked against the finished ceiling but are not part
// of the calibration, so a class only they reach is logged as CALGAP-CLASS-VERIFIED.
//
// What this does NOT verify: that a matching seed was measured with a cost
// representative of its class; only that such a seed exists in the corpus.

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
	"github.com/keyorixhq/keyorix/internal/pgxlimits"
)

// pgxFirstMsg returns the body length claimed by the first message (type byte,
// 4-byte length including itself) and the body bytes present after the header.
func pgxFirstMsg(s []byte) (claimed uint32, body []byte, ok bool) {
	if len(s) < 5 {
		return 0, nil, false
	}
	n := binary.BigEndian.Uint32(s[1:5])
	if n < 4 {
		return 0, nil, false
	}
	return n - 4, s[5:], true
}

// pgxRepeats counts non-overlapping occurrences of the first message header (type
// byte and length) in s. It does not parse the stream: the committed notice-flood
// seed declares one byte more than each notice carries, so a length-walking count
// would see one message.
func pgxRepeats(s []byte) int {
	if len(s) < 5 {
		return 0
	}
	return bytes.Count(s, s[:5])
}

// pgxTLSRecordLen is the length field of a TLS record header that follows the 'S'
// reply of the SSL negotiation (type, 2 version bytes, 2 length bytes).
func pgxTLSRecordLen(s []byte) (int, bool) {
	if len(s) < 6 || s[0] != 'S' {
		return 0, false
	}
	return int(s[4])<<8 | int(s[5]), true
}

// pgxSSLClassDecls: the SSL negotiation reply is one byte, then whatever a TLS client
// reads; the length-claiming structure there is the TLS record length. 0x4000 is the
// 16 KiB plaintext record size (TODO-CITATION: RFC section not checked from the repo);
// "over cap" is a record claiming more than that plus the expansion allowance.
func pgxSSLClassDecls() []resguard.ClassDecl {
	return []resguard.ClassDecl{
		{Class: resguard.ClassLenAtMax, Match: func(s []byte) bool { n, ok := pgxTLSRecordLen(s); return ok && n >= 0x4000 }},
		{Class: resguard.ClassLenOverCap, Match: func(s []byte) bool { n, ok := pgxTLSRecordLen(s); return ok && n > 0x4800 }},
		{Class: resguard.ClassNested, NotApplicable: "the negotiation reply is one byte followed by a TLS record header; no nested structure is driven"},
		{Class: resguard.ClassRepeated, Match: func(s []byte) bool { return len(s) >= 5 && bytes.Count(s, []byte{0x16, 0x03}) >= 16 }},
		{Class: resguard.ClassEmpty, Match: func(s []byte) bool { return len(s) == 0 }},
	}
}

func pgxClassDecls() []resguard.ClassDecl {
	limit := uint32(pgxlimits.MaxProtocolMessageBodyLen)
	return []resguard.ClassDecl{
		{Class: resguard.ClassLenAtMax, Match: func(s []byte) bool {
			n, body, ok := pgxFirstMsg(s)
			// a body length at the product cap, or the maximal 16-bit element count in a tiny body
			return ok && (n == limit || (n == 2 && len(body) >= 2 && body[0] == 0xff && body[1] == 0xff))
		}},
		{Class: resguard.ClassLenOverCap, Match: func(s []byte) bool {
			n, _, ok := pgxFirstMsg(s)
			return ok && n > limit
		}},
		{Class: resguard.ClassNested, NotApplicable: "the v3 reply messages on these paths are a type byte, a length and a flat body; no recursive structure (TODO-CITATION: no spec section was checked from the repo)"},
		{Class: resguard.ClassRepeated, Match: func(s []byte) bool { return pgxRepeats(s) >= 16 }},
		{Class: resguard.ClassEmpty, Match: func(s []byte) bool { return len(s) == 0 }},
	}
}

func TestResguardPgxHostileClasses(t *testing.T) {
	for _, tgt := range pgxCalTargets() {
		t.Run(tgt.name, func(t *testing.T) {
			var verified [][]byte
			if tgt.lengthPrefixed {
				verified = pgxHostileClaims()
			}
			decls := pgxClassDecls()
			if tgt.name == "pgx_ssl" {
				decls = pgxSSLClassDecls()
			}
			resguard.CheckHostileClasses(t.Logf, t.Fatalf, tgt.name, tgt.corpus, verified, decls)
		})
	}
}
