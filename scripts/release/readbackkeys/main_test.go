package main

import (
	"bytes"
	"strings"
	"testing"
)

const testKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="

func TestListShapeAcceptsOldAndDatedLines(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     bool
	}{
		{"old single", "a=" + testKey, true},
		{"old list", "a=" + testKey + ",b=" + testKey, true},
		{"dated single", "a=" + testKey + "@2028-06-30", true},
		{"dated beside undated", "a=" + testKey + "@2028-06-30,b=" + testKey, true},
		{"undated beside dated", "a=" + testKey + ",b=" + testKey + "@2028-06-30", true},
		{"empty suffix still has the shape", "a=" + testKey + "@", true},
		{"bad date still has the shape", "a=" + testKey + "@2028-6-30", true},
		{"space in suffix", "a=" + testKey + "@2028 06", false},
		{"no key", "a=@2028-06-30", false},
		{"two suffixes", "a=" + testKey + "@2028-06-30@2029-01-01", false},
		{"unrelated literal", "tls=preferred", false},
	} {
		if got := listShape.MatchString(tc.in); got != tc.want {
			t.Errorf("%s: listShape(%q) = %v, want %v", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestCheckSuffixes(t *testing.T) {
	for _, tc := range []struct {
		name, in, wantMsg string
	}{
		{"none", "a=" + testKey + ",b=" + testKey, ""},
		{"valid", "a=" + testKey + "@2028-06-30,b=" + testKey + "@2028-12-31", ""},
		{"leap day", "a=" + testKey + "@2028-02-29", ""},
		{"not padded", "a=" + testKey + "@2028-6-30", `"@2028-6-30"`},
		{"empty", "a=" + testKey + "@", `"@"`},
		{"word", "a=" + testKey + "@soon", "want @YYYY-MM-DD"},
		{"not a day", "a=" + testKey + "@2027-02-29", "not a calendar date"},
		{"second entry bad", "a=" + testKey + ",b=" + testKey + "@20280630", `key "b"`},
	} {
		got := checkSuffixes(tc.in)
		if tc.wantMsg == "" && got != "" || tc.wantMsg != "" && !strings.Contains(got, tc.wantMsg) {
			t.Errorf("%s: checkSuffixes = %q, want to contain %q", tc.name, got, tc.wantMsg)
		}
		if strings.Contains(got, testKey) {
			t.Errorf("%s: message repeats the key value: %q", tc.name, got)
		}
	}
}

func TestRunNeedsOneArgument(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run(nil, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "usage") {
		t.Fatalf("rc=%d stderr=%q", rc, errb.String())
	}
}
