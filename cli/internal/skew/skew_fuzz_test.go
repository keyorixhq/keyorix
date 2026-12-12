package skew

import (
	"regexp"
	"strconv"
	"testing"

	"github.com/keyorixhq/keyorix/pkg/releasever"
)

// strictSemver matches plain [v]MAJOR.MINOR.PATCH with nothing after it: for such inputs
// the expected refuse decision is derived below without releasever, so a defect in the
// comparison cannot hide behind the oracle using the same code.
//
// SemVer 2.0.0 forbids leading zeros in the numeric parts, so "01.2.3" is not a version:
// it is garbage and Check fails open on it, exactly like "dev".
var strictSemver = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// preSemver matches [v]MAJOR.MINOR.PATCH-PRE with a pre-release made of dot-separated
// non-empty [0-9A-Za-z-] identifiers (no build metadata, no leading-zero numeric parts, so
// every match is a valid SemVer pre-release).
var preSemver = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)$`)

// preTriple returns the number of a [v]MAJOR.MINOR.PATCH-PRE string and whether it has a
// pre-release part; ok is false when s is not of that shape or a numeric part has a
// leading zero (which releasever rejects).
func preTriple(s string) (triple [3]int, pre bool, ok bool) {
	// releasever refuses inputs longer than 256 bytes (garbage, so Check fails open).
	if len(s) > 256 {
		return [3]int{}, false, false
	}
	m := preSemver.FindStringSubmatch(s)
	if m == nil {
		return [3]int{}, false, false
	}
	for i := range 3 {
		if len(m[i+1]) > 1 && m[i+1][0] == '0' {
			return [3]int{}, false, false
		}
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false, false
		}
		triple[i] = n
	}
	return triple, true, true
}

func strictTriple(s string) ([3]int, bool) {
	m := strictSemver.FindStringSubmatch(s)
	if m == nil {
		return [3]int{}, false
	}
	var out [3]int
	for i := range 3 {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// FuzzSkewCheck fuzzes Check against arbitrary CLI/server version identity
// tuples. Check's own doc comment (skew.go) documents the exact contract this
// oracle re-derives independently rather than re-asserting Check's own
// internals against themselves:
//
//  1. minimum_cli_version is a hard policy floor, checked FIRST: it refuses
//     the CLI (Result.Refuse) if and only if BOTH cliVersion and
//     serverMinCLI parse as MAJOR.MINOR.PATCH semver AND either the major
//     line differs or cliVersion is below the floor. An unparseable side
//     (e.g. a "dev" build, or garbage server-supplied text) deliberately
//     fails OPEN to the epoch check below rather than refusing on a parse
//     error alone -- skew.go's own comment calls this out by name ("a dev
//     build failing open here is deliberate"), so this is the package's
//     documented fallback for an unparseable/old-style version string, not
//     an oversight this oracle should paper over.
//  2. The epoch check (api_version vs. the CLI's compiled target) can only
//     ever produce "compatible" (empty Result) or "warn" (Result.Warning
//     set) -- it can never refuse.
//  3. Result's own fields are mutually exclusive per its doc comment:
//     Reason is set if and only if Refuse is true; Warning is only ever set
//     when Refuse is false.
//  4. Check never panics on any input, including non-semver, empty, or
//     adversarial strings on either side. (No hang-guard wrapper here,
//     unlike this repo's root-module fuzz targets: internal/fuzzutil lives
//     in the main module, and this cli module deliberately carries zero
//     dependency on it -- ADR-108 Decision A, enforced by
//     cli/internal/depguard. Check is a small, loop-bounded pure function
//     with no I/O, so a hang is not a realistic failure mode here.)
func FuzzSkewCheck(f *testing.F) {
	seeds := []struct {
		cliVersion   string
		cliTargetAPI int
		serverAPI    int
		serverMinCLI string
	}{
		{"1.4.2", 1, 1, "1.0.0"},            // matching versions, fully compatible
		{"1.4.2", 1, 2, "1.0.0"},            // minor skew: server epoch ahead -> warn
		{"1.4.2", 2, 1, "1.0.0"},            // minor skew: CLI epoch ahead -> warn
		{"1.9.9", 1, 1, "2.0.0"},            // major skew vs. minimum -> refuse
		{"1.2.0", 1, 1, "1.5.0"},            // CLI too old vs. minimum -> refuse
		{"1.4.2", 1, 1, "not-a-version"},    // garbage minimum_cli_version -> fails open to epoch check
		{"not-a-version", 1, 1, "1.0.0"},    // garbage/unparseable cliVersion -> fails open to epoch check
		{"", 0, 0, ""},                      // all empty
		{"dev", 1, 1, "1.5.0"},              // dev build fails open (skew.go's own documented case)
		{"1.4.1", 1, 1, "1.4.2"},            // only the patch is lower -> refuse
		{"1.3.9", 1, 1, "1.4.0"},            // only the minor is lower -> refuse
		{"1.5.0", 1, 1, "1.4.9"},            // minor higher, patch lower -> compatible
		{"1.4.2", 1, 1, "1.4.2"},            // exactly at the floor -> compatible
		{"v1.4.2", 1, 1, "1.4.3"},           // leading v, patch lower -> refuse
		{"1.4.2-rc1", 1, 1, "1.4.3"},        // prerelease below the floor's patch -> refuse
		{"1.4.2+build", 1, 1, "1.4.2"},      // build suffix ignored -> compatible
		{"1.4.2-rc.1", 1, 1, "1.4.2"},       // rc CLI vs final floor of the same number -> refuse
		{"1.4.2", 1, 1, "1.4.2-rc.1"},       // final CLI vs rc floor of the same number -> compatible
		{"1.4.2-rc.2", 1, 1, "1.4.2-rc.10"}, // numeric pre-release identifiers compare numerically -> refuse
		{"2.0.0", 1, 1, "1.0.0"},            // newer major than the floor -> refuse (different line)
		{"1.4.2", 3, 1, "1.0.0"},            // CLI epoch ahead -> warn, never refuse
	}
	for _, s := range seeds {
		f.Add(s.cliVersion, s.cliTargetAPI, s.serverAPI, s.serverMinCLI)
	}

	f.Fuzz(func(t *testing.T, cliVersion string, cliTargetAPI int, serverAPI int, serverMinCLI string) {
		result := Check(cliVersion, cliTargetAPI, serverAPI, serverMinCLI)

		if result.Refuse {
			if result.Reason == "" {
				t.Fatalf("Refuse=true but Reason is empty (cliVersion=%q cliTargetAPI=%d serverAPI=%d serverMinCLI=%q)", cliVersion, cliTargetAPI, serverAPI, serverMinCLI)
			}
			if result.Warning != "" {
				t.Fatalf("Refuse=true but Warning is also set: %q (cliVersion=%q cliTargetAPI=%d serverAPI=%d serverMinCLI=%q)", result.Warning, cliVersion, cliTargetAPI, serverAPI, serverMinCLI)
			}
		} else if result.Reason != "" {
			t.Fatalf("Refuse=false but Reason is set: %q (cliVersion=%q cliTargetAPI=%d serverAPI=%d serverMinCLI=%q)", result.Reason, cliVersion, cliTargetAPI, serverAPI, serverMinCLI)
		}

		// Derive the expected refuse decision from the documented contract above,
		// using pkg/releasever's SemVer 2.0.0 parse and precedence (the same code
		// Check delegates to), and cross-check the plain-triple and same-number
		// pre-release cases against references that do not use it.
		wantRefuse := false
		if serverMinCLI != "" {
			cliV, err1 := releasever.Parse(cliVersion)
			minV, err2 := releasever.Parse(serverMinCLI)
			if err1 == nil && err2 == nil {
				if cliV.Major != minV.Major || releasever.Compare(cliV, minV) < 0 {
					wantRefuse = true
				}
			}
		}
		if a, ok := strictTriple(cliVersion); ok && serverMinCLI != "" {
			if b, ok2 := strictTriple(serverMinCLI); ok2 {
				indep := a[0] != b[0] || a[1] < b[1] || (a[1] == b[1] && a[2] < b[2])
				if result.Refuse != indep {
					t.Fatalf("strict semver: Refuse = %v, independent reference %v (cli=%q min=%q)", result.Refuse, indep, cliVersion, serverMinCLI)
				}
			}
		}
		// A pre-release of the floor's own number sorts below the floor (SemVer 2.0.0
		// section 11), and the final release of a pre-release floor's number is at or
		// above it: refuse in the first case, never in the second.
		if b, ok := strictTriple(serverMinCLI); ok {
			if a, pre, ok2 := preTriple(cliVersion); ok2 && a == b && pre {
				if !result.Refuse {
					t.Fatalf("pre-release CLI %q passed its own final floor %q", cliVersion, serverMinCLI)
				}
			}
		}
		if a, ok := strictTriple(cliVersion); ok {
			if b, pre, ok2 := preTriple(serverMinCLI); ok2 && a == b && pre {
				if result.Refuse {
					t.Fatalf("final CLI %q refused by the pre-release floor %q of the same number", cliVersion, serverMinCLI)
				}
			}
		}
		if result.Refuse != wantRefuse {
			t.Fatalf("Refuse = %v, want %v (cliVersion=%q cliTargetAPI=%d serverAPI=%d serverMinCLI=%q result=%+v)", result.Refuse, wantRefuse, cliVersion, cliTargetAPI, serverAPI, serverMinCLI, result)
		}

		if !result.Refuse {
			wantWarning := serverAPI != cliTargetAPI
			gotWarning := result.Warning != ""
			if gotWarning != wantWarning {
				t.Fatalf("warning present = %v, want %v (cliVersion=%q cliTargetAPI=%d serverAPI=%d serverMinCLI=%q result=%+v)", gotWarning, wantWarning, cliVersion, cliTargetAPI, serverAPI, serverMinCLI, result)
			}
		}
	})
}
