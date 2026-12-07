package libconformance

import (
	"testing"

	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/complexity"
)

// yamlComplexityBudget is the cost ceiling for FuzzYAMLParseComplexity and for
// the yaml case of TestComplexityOracleRedGreen (one definition, so the two
// cannot drift). yaml v4's own expansion budget should keep decoding linear in
// the input; a 2 MiB floor plus a 2048 B/byte slope flags a genuine blow-up
// while tolerating the moderate fan-out of legitimate alias reuse. No fixed
// absolute ceiling (no network size limit applies); the slope is the oracle.
//
// Why 2048 and not 512 (FZI-305): nested flow collections cost about 0.4-0.96
// KiB per input byte, linearly in depth, until the parser's hard depth cap
// (10000 levels, "exceeded max depth of 10000") stops it; beyond the cap the
// cost is flat. Measured on go.yaml.in/yaml/v4 v4.0.0 over 30 unit shapes
// ("[", "{a: b, c: ", "[a,b,c,d,e,f,", ...), the worst was 957 B/byte above the
// floor, so 512 flagged plain deep nesting (a 3697-byte "[{{{..." allocated
// 4.13 MB against a 3.99 MB budget) as an amplification. 2048 leaves 2.1x
// headroom over that. Real amplification stays far above it: duplicate map keys
// decode O(n^2) (FINDING Y1) at 12,800 B/byte for 2.5 KB and 38,000 B/byte for
// 7.5 KB, so the duplicate-key red case in TestComplexityOracleRedGreen still
// fires. The depth-nesting seeds in testdata/fuzz/FuzzYAMLParseComplexity pin
// the shapes that sit closest to this slope.
var yamlComplexityBudget = complexity.Budget{
	MaxAllocBytesPerByte: 2048,
	FloorBytes:           2 << 20,
}

// FuzzYAMLParseComplexity is a cost-per-byte oracle over go.yaml.in/yaml/v4's
// decoder, with a focus on the anchor/alias/merge-key expansion that is the
// classic YAML "billion laughs" amplification: a few hundred bytes of nested
// aliases (`a: &a [*b,*b]; b: &b [*c,*c]; ...`) expand to an exponentially large
// in-memory structure.
//
// Reachability (recorded honestly): in Keyorix today yaml v4 parses OPERATOR-
// controlled input, not network-attacker input — server/CLI config
// (internal/config/config.go), k8s sync config (internal/k8ssync/config.go),
// and `keyorix secret import` of a local YAML file
// (cli/cmd/secret_import_parsers.go). An operator importing a hostile YAML file,
// or a config supplied by a lower-trust automation layer, is the realistic
// threat; there is no network path that reaches yaml v4 with a size cap. This
// target is therefore primarily an UPSTREAM-ready amplification check (and a
// regression guard should a future feature expose yaml v4 to the network).
//
// Property: decoding N bytes of YAML must allocate O(N). the yaml library added
// an alias-expansion budget after the original billion-laughs report; this target
// is the standing check that the budget is still effective for the versions
// Keyorix pins.
//
// What this oracle does NOT verify:
//   - Nothing about the decoded value. Cost only.
//   - It decodes into interface{}; decoding into a typed struct (as config does)
//     has a different, generally smaller, profile — this is the permissive
//     worst case.
//   - Allocated bytes, not CPU.
func FuzzYAMLParseComplexity(f *testing.F) {
	f.Add([]byte("a: 1\n"))
	f.Add([]byte("- 1\n- 2\n- 3\n"))
	f.Add([]byte("a: &x 1\nb: *x\n")) // simple alias
	f.Add([]byte("<<: &m {a: 1}\nc:\n  <<: *m\n"))
	// A compact billion-laughs seed (bounded so the seed itself is cheap).
	f.Add([]byte("a: &a [x,x]\nb: &b [*a,*a]\nc: &c [*b,*b]\nd: [*c,*c]\n"))
	f.Add([]byte(""))

	budget := yamlComplexityBudget

	f.Fuzz(func(t *testing.T, data []byte) {
		n := len(data)
		c := complexity.Measure(func() {
			var v any
			_ = yaml.Unmarshal(data, &v) // result/err discarded; cost is the property
		})
		budget.Check(t.Fatalf, "yaml.Unmarshal", n, c)
	})
}
