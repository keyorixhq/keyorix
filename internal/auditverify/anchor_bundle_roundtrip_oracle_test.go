package auditverify_test

import (
	"bytes"
	"math"
	"testing"
	"unicode/utf8"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/roundtrip"
)

// anchorCodec pairs the export-checkpoint writer with the parser the verifier
// uses. The text form is the JSON file; the value is the bundle struct.
var anchorCodec = roundtrip.Codec[auditverify.ExternalAnchorBundle]{
	Name: "external anchor bundle",
	Parse: func(s string) (auditverify.ExternalAnchorBundle, bool) {
		b, err := auditverify.ParseExternalAnchorBundle([]byte(s))
		if err != nil {
			return auditverify.ExternalAnchorBundle{}, false
		}
		return *b, true
	},
	Serialise: func(b auditverify.ExternalAnchorBundle) string {
		out, err := auditverify.MarshalAnchorBundle(&b)
		if err != nil {
			return "marshal error: " + err.Error()
		}
		return string(out)
	},
	Equal: func(a, b auditverify.ExternalAnchorBundle) bool {
		return a.ChainedEvents == b.ChainedEvents && a.HeadID == b.HeadID && a.HeadHash == b.HeadHash &&
			a.KeyVersion == b.KeyVersion && a.Signature == b.Signature && bytes.Equal(a.AnchorToken, b.AnchorToken) &&
			a.AnchorProvider == b.AnchorProvider && a.DeploymentID == b.DeploymentID
	},
}

// anchorInDomain: the required fields are present, strings are valid UTF-8
// (a JSON string cannot carry other bytes) and the deployment id is well formed.
func anchorInDomain(b auditverify.ExternalAnchorBundle) bool {
	for _, f := range []string{b.HeadHash, b.KeyVersion, b.Signature, b.AnchorProvider, b.DeploymentID} {
		if !utf8.ValidString(f) {
			return false
		}
	}
	return b.HeadHash != "" && b.Signature != "" &&
		(b.DeploymentID == "" || auditverify.ValidDeploymentID(b.DeploymentID))
}

func anchorSeeds() []auditverify.ExternalAnchorBundle {
	return []auditverify.ExternalAnchorBundle{
		{ChainedEvents: 1, HeadID: 1, HeadHash: "aa", KeyVersion: "1", Signature: "bb"},
		{ChainedEvents: math.MaxInt64, HeadID: math.MaxUint64, HeadHash: "aa", Signature: "bb"},
		{ChainedEvents: math.MinInt64, HeadID: 1<<53 + 1, HeadHash: "aa", Signature: "bb"},
		{ChainedEvents: 0, HeadID: 0, HeadHash: "é\u200b\u202e", Signature: "\"\\/<>&", AnchorToken: []byte{0, 1, 0xff}, AnchorProvider: "tsa", DeploymentID: "dep.1"},
	}
}

func TestAnchorBundleCodecOracle(t *testing.T) {
	for _, b := range anchorSeeds() {
		if !anchorInDomain(b) {
			t.Fatalf("seed outside the codec domain: %+v", b)
		}
		if err := anchorCodec.CheckValue(b); err != nil {
			t.Error(err)
		}
		if err := anchorCodec.CheckText(anchorCodec.Serialise(b)); err != nil {
			t.Error(err)
		}
	}
	// Number edge values as hand-written text: exact integers beyond 2^53,
	// exponent and fractional spellings, negative zero.
	for _, n := range []string{"9007199254740993", "18446744073709551615", "1e3", "1.0", "-0", "1E2", "00", "-9223372036854775808"} {
		text := `{"chained_events":` + n + `,"head_id":` + n + `,"head_hash":"a","signature":"b"}`
		if err := anchorCodec.CheckText(text); err != nil {
			t.Errorf("number %s: %v", n, err)
		}
	}
}

func FuzzAnchorBundleCodecOracle(f *testing.F) {
	for _, b := range anchorSeeds() {
		f.Add(anchorCodec.Serialise(b), b.ChainedEvents, b.HeadID, b.HeadHash, b.Signature, b.AnchorToken, b.DeploymentID)
	}
	f.Add(`{"head_hash":"a","signature":"b","head_id":1e3}`, int64(0), uint64(0), "a", "b", []byte(nil), "")
	f.Fuzz(func(t *testing.T, text string, chained int64, head uint64, hash, sig string, token []byte, dep string) {
		if err := anchorCodec.CheckText(text); err != nil {
			t.Fatal(err)
		}
		if len(token) == 0 {
			token = nil // omitempty: an empty token is not written
		}
		b := auditverify.ExternalAnchorBundle{ChainedEvents: chained, HeadID: head, HeadHash: hash, Signature: sig, AnchorToken: token, DeploymentID: dep}
		if anchorInDomain(b) {
			if err := anchorCodec.CheckValue(b); err != nil {
				t.Fatal(err)
			}
		}
	})
}
