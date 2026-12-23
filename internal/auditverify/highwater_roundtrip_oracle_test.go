package auditverify_test

import (
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/roundtrip"
)

// hw is a decoded high-water mark: the checkpoint snapshot plus its signature.
type hw struct {
	cp  auditverify.Checkpoint
	sig string
}

var highWaterCodec = roundtrip.Codec[hw]{
	Name: "audit high-water mark",
	Parse: func(s string) (hw, bool) {
		cp, sig, ok := auditverify.ParseHighWater(s)
		if !ok {
			return hw{}, false
		}
		return hw{cp: *cp, sig: sig}, true
	},
	Serialise: func(x hw) string {
		cp := x.cp
		return auditverify.EncodeHighWater(&cp, x.sig)
	},
	Equal: func(a, b hw) bool {
		return a.sig == b.sig && a.cp.ChainedEvents == b.cp.ChainedEvents && a.cp.HeadID == b.cp.HeadID &&
			a.cp.HeadHash == b.cp.HeadHash && a.cp.KeyVersion == b.cp.KeyVersion &&
			a.cp.Seals == b.cp.Seals && a.cp.SealDigest == b.cp.SealDigest && a.cp.DeploymentID == b.cp.DeploymentID
	},
}

// highWaterInDomain reports whether x is a value the layout is defined on:
// fields free of the \x1f separator, a seal digest exactly when seals exist,
// and a deployment id of the documented charset.
func highWaterInDomain(x hw) bool {
	for _, f := range []string{x.cp.HeadHash, x.cp.KeyVersion, x.sig, x.cp.SealDigest, x.cp.DeploymentID} {
		if strings.Contains(f, "\x1f") || !utf8.ValidString(f) {
			return false
		}
	}
	if x.cp.Seals < 0 || (x.cp.Seals > 0) != (x.cp.SealDigest != "") {
		return false
	}
	if x.cp.DeploymentID != "" && !auditverify.ValidDeploymentID(x.cp.DeploymentID) {
		return false
	}
	return x.cp.DeploymentID != "" || x.cp.Seals > 0 || x.cp.SealDigest == ""
}

func highWaterSeeds() []hw {
	mk := func(chained int64, head uint64, hash, kv, sig string, seals int, digest, dep string) hw {
		return hw{cp: auditverify.Checkpoint{ChainedEvents: chained, HeadID: head, HeadHash: hash, KeyVersion: kv, Seals: seals, SealDigest: digest, DeploymentID: dep}, sig: sig}
	}
	return []hw{
		mk(0, 0, "aa", "1", "bb", 0, "", ""),
		mk(10, 9, "aa", "k2", "bb", 0, "", ""),
		mk(math.MaxInt64, math.MaxUint64, "aa", "1", "bb", 0, "", ""),
		mk(-1, 1, "aa", "1", "bb", 0, "", ""),
		mk(5, 4, "aa", "1", "bb", 2, "dd", ""),
		mk(5, 4, "aa", "1", "bb", 0, "", "dep-1"),
		mk(5, 4, "aa", "1", "bb", 3, "dd", "dep_1.x"),
		mk(1, 1, "", "", "", 0, "", ""),
	}
}

func TestHighWaterCodecOracle(t *testing.T) {
	for _, x := range highWaterSeeds() {
		if !highWaterInDomain(x) {
			t.Fatalf("seed outside the codec domain: %+v", x)
		}
		if err := highWaterCodec.CheckValue(x); err != nil {
			t.Error(err)
		}
		if err := highWaterCodec.CheckText(highWaterCodec.Serialise(x)); err != nil {
			t.Error(err)
		}
	}
}

func FuzzHighWaterCodecOracle(f *testing.F) {
	for _, x := range highWaterSeeds() {
		f.Add(highWaterCodec.Serialise(x), x.cp.ChainedEvents, x.cp.HeadID, x.cp.HeadHash, x.cp.KeyVersion, x.sig, x.cp.Seals, x.cp.SealDigest, x.cp.DeploymentID)
	}
	f.Add("v2\x1f0\x1f\x1f1\x1f1\x1fh\x1fk\x1fs", int64(1), uint64(1), "h", "k", "s", 0, "", "")
	f.Fuzz(func(t *testing.T, text string, chained int64, head uint64, hash, kv, sig string, seals int, digest, dep string) {
		if err := highWaterCodec.CheckText(text); err != nil {
			t.Fatal(err)
		}
		x := hw{cp: auditverify.Checkpoint{ChainedEvents: chained, HeadID: head, HeadHash: hash, KeyVersion: kv, Seals: seals, SealDigest: digest, DeploymentID: dep}, sig: sig}
		if highWaterInDomain(x) {
			if err := highWaterCodec.CheckValue(x); err != nil {
				t.Fatal(err)
			}
		}
	})
}
