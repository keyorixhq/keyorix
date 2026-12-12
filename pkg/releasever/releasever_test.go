package releasever

import (
	"errors"
	"strings"
	"testing"
)

// TestCompare_SemVerSpecOrder walks the precedence chains given in SemVer 2.0.0 section 11
// and checks every pair in both directions, so the ordering is total and antisymmetric.
func TestCompare_SemVerSpecOrder(t *testing.T) {
	chains := [][]string{
		{"1.0.0", "2.0.0", "2.1.0", "2.1.1"},
		{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"},
		// Keyorix release shapes.
		{"v0.97.0", "v0.98.0-rc.1", "v0.98.0-rc.2", "v0.98.0-rc.10", "v0.98.0", "v0.98.1-rc.1", "v0.98.1"},
	}
	for _, chain := range chains {
		for i := range chain {
			for j := range chain {
				got, err := CompareStrings(chain[i], chain[j])
				if err != nil {
					t.Fatalf("CompareStrings(%q, %q): %v", chain[i], chain[j], err)
				}
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				if got != want {
					t.Errorf("CompareStrings(%q, %q) = %d, want %d", chain[i], chain[j], got, want)
				}
			}
		}
	}
}

func TestCompare_Table(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.2.3", "1.2.3", 0},                                                  // "v" prefix is optional
		{" v1.2.3 ", "1.2.3", 0},                                                // surrounding whitespace ignored
		{"1.0.0+build.1", "1.0.0+build.2", 0},                                   // build metadata ignored
		{"1.0.0-rc.1+a", "1.0.0-rc.1", 0},                                       // build metadata ignored on a pre-release
		{"1.0.0-rc.1", "1.0.0+build", -1},                                       // ...and never lifts a pre-release to final
		{"1.0.0-rc.1", "1.0.0", -1},                                             // pre-release below final
		{"1.0.0", "1.0.0-rc.1", 1},                                              // final above pre-release
		{"1.0.0-rc.9", "1.0.0-rc.10", -1},                                       // numeric identifiers compare numerically
		{"1.0.0-1", "1.0.0-alpha", -1},                                          // numeric below alphanumeric
		{"1.0.0-Beta", "1.0.0-alpha", -1},                                       // alphanumeric in ASCII order
		{"1.0.0-alpha", "1.0.0-alpha.0", -1},                                    // shorter identifier set is lower
		{"1.0.0-a-b", "1.0.0-a", 1},                                             // hyphen inside an identifier
		{"1.0.0-rc.1", "0.99.99", 1},                                            // core version decides first
		{"10.0.0", "9.0.0", 1},                                                  // numeric, not lexical, core
		{"1.0.0-99999999999999999999999", "1.0.0-100000000000000000000000", -1}, // beyond uint64
		{"1.0.0-18446744073709551616", "1.0.0-18446744073709551615", 1},
	}
	for _, c := range cases {
		got, err := CompareStrings(c.a, c.b)
		if err != nil {
			t.Fatalf("CompareStrings(%q, %q): %v", c.a, c.b, err)
		}
		if got != c.want {
			t.Errorf("CompareStrings(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if rev, _ := CompareStrings(c.b, c.a); rev != -c.want {
			t.Errorf("CompareStrings(%q, %q) = %d, want %d", c.b, c.a, rev, -c.want)
		}
	}
}

func TestParse_Fields(t *testing.T) {
	v, err := Parse("v0.98.0-rc.1+sha.abc")
	if err != nil {
		t.Fatal(err)
	}
	if v.Major != 0 || v.Minor != 98 || v.Patch != 0 || !v.IsPrerelease() || v.String() != "0.98.0-rc.1" {
		t.Fatalf("got %+v (%s)", v, v)
	}
	v, err = Parse("v0.98.0")
	if err != nil {
		t.Fatal(err)
	}
	if v.IsPrerelease() || v.String() != "0.98.0" {
		t.Fatalf("got %+v", v)
	}
}

// TestParse_RejectsGarbage: every malformed input is an error wrapping ErrInvalid, and
// none panics.
func TestParse_RejectsGarbage(t *testing.T) {
	bad := []string{
		"", "v", "vv1.0.0", "1", "1.0", "1.0.0.0", "1..0", ".1.0.0", "1.0.0.",
		"-1.0.0", "1.-2.0", "+1.0.0", "1.x.0", "a.b.c", "1 .0.0",
		"01.0.0", "1.00.0", "1.0.01", // leading zeros in the core
		"18446744073709551616.0.0",                                                   // overflows uint64
		"1.0.0-", "1.0.0-rc..1", "1.0.0-rc.", "1.0.0-.rc", "1.0.0-01", "1.0.0-rc.01", // bad pre-release
		"1.0.0+", "1.0.0+a..b", "1.0.0+a+b", "1.0.0-rc+", // bad build metadata
		"1.0.0-rc_1", "1.0.0-rc.1\x00", "1.0.0-ü", "1.0.0+ü", "1.0.0-rc 1",
		"V1.0.0", "version1.0.0", "latest", "dev", "\x00\x01\x02",
		"1.0.0-" + strings.Repeat("a", maxLen),
	}
	for _, s := range bad {
		v, err := Parse(s)
		if err == nil {
			t.Errorf("Parse(%q) = %+v, want error", s, v)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error %v does not wrap ErrInvalid", s, err)
		}
		if _, err := CompareStrings(s, "1.0.0"); err == nil {
			t.Errorf("CompareStrings(%q, 1.0.0) ordered garbage", s)
		}
		if _, err := CompareStrings("1.0.0", s); err == nil {
			t.Errorf("CompareStrings(1.0.0, %q) ordered garbage", s)
		}
	}
	// Leading zeros are fine in build metadata, and "0" alone is fine everywhere.
	for _, s := range []string{"0.0.0", "1.0.0-0", "1.0.0-0a", "1.0.0+001", "1.0.0-rc.0+0"} {
		if _, err := Parse(s); err != nil {
			t.Errorf("Parse(%q): %v", s, err)
		}
	}
}
