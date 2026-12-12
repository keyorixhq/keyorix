package mysqlhostile

// resguard_mysql_classes_test.go: the hostile-seed-class half of the calibration-gap
// check (resguard.CheckHostileClasses) for the three mysql targets. Report-only
// unless RESGUARD_CALGAP_ENFORCE=1. There is no "verified" seed set here: the mysql
// targets carry no claimed-size seeds, so a class the corpus lacks is plainly missing.
//
// What this does NOT verify: that a matching seed was measured with a cost
// representative of its class; only that such a seed exists in the corpus.

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
)

// mysqlPacketLens returns the claimed payload length of each packet walked from the
// start of s (3-byte little-endian length, 1-byte sequence, payload), stopping at
// the first packet that does not fit.
func mysqlPacketLens(s []byte) []int {
	var out []int
	for len(s) >= 4 {
		n := int(s[0]) | int(s[1])<<8 | int(s[2])<<16
		out = append(out, n)
		if len(s) < 4+n {
			break
		}
		s = s[4+n:]
	}
	return out
}

func mysqlClassDecls() []resguard.ClassDecl {
	return []resguard.ClassDecl{
		{Class: resguard.ClassLenAtMax, Match: func(s []byte) bool {
			l := mysqlPacketLens(s)
			return len(l) > 0 && l[0] == mysqlMaxPacket
		}},
		{Class: resguard.ClassLenOverCap, NotApplicable: "the packet length is a 3-byte field, so no value exceeds the per-packet maximum; the over-cap shape is a continuation packet after a maximal one, covered by len-at-max only as far as the first packet"},
		{Class: resguard.ClassNested, NotApplicable: "packets are flat (length, sequence, payload); a result set is a sequence of packets, not nested"},
		{Class: resguard.ClassRepeated, Match: func(s []byte) bool { return len(mysqlPacketLens(s)) >= 16 }},
		{Class: resguard.ClassEmpty, Match: func(s []byte) bool { return len(s) == 0 }},
	}
}

func TestResguardMySQLHostileClasses(t *testing.T) {
	for _, tgt := range mysqlCalTargets() {
		t.Run(tgt.name, func(t *testing.T) {
			resguard.CheckHostileClasses(t.Logf, t.Fatalf, tgt.name, tgt.corpus, nil, mysqlClassDecls())
		})
	}
}
