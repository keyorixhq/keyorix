package deploy

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	// A logical `RUN ... apk add ... --upgrade ...` line (continuations are
	// joined by apkUpgradeArgs before matching).
	apkUpgradeRunRE = regexp.MustCompile(`(?m)^RUN\s.*\bapk add\b.*--upgrade\b.*$`)
	// One floor: a single-quoted `<package>>=<version>-r<release>` argument.
	apkFloorRE = regexp.MustCompile(`^'([a-z0-9][a-z0-9._+-]*)>=(\d[0-9A-Za-z._]*-r\d+)'$`)
	// An unquoted package name with no version constraint.
	apkPlainPkgRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]*$`)
)

// requiredApkFloors is the minimum floor each Dockerfile must carry for the
// packages Trivy flagged in the nightly docker-publish scan (see the comment
// table above the apk line in web/Dockerfile). A floor may be higher than the
// minimum, never lower or absent. Raise a minimum here in the same commit that
// raises the floor; drop an entry when the base digest ships the fixed version.
var requiredApkFloors = []struct {
	dockerfile string
	pkg        string
	min        string
}{
	{"web/Dockerfile", "libcrypto3", "3.5.10-r0"},
	{"web/Dockerfile", "libssl3", "3.5.10-r0"},
	{"web/Dockerfile", "libxml2", "2.13.9-r5"},
	// server/Dockerfile (also the server-airgap image) inherits libcrypto3 and
	// libssl3 from alpine:3.24 for busybox wget (HEALTHCHECK, entrypoint.sh) and
	// deletes the apk database, so Trivy cannot see them there: the floor is the
	// only protection. It has no libxml2.
	{"server/Dockerfile", "libcrypto3", "3.5.10-r0"},
	{"server/Dockerfile", "libssl3", "3.5.10-r0"},
}

// TestApkFloorsMeetRequiredMinimums: every entry of requiredApkFloors is present
// in its Dockerfile at or above the minimum. Removing or lowering a floor turns
// this red in PR CI; the nightly Trivy scan would only notice a day after merge,
// and not at all for server/Dockerfile.
func TestApkFloorsMeetRequiredMinimums(t *testing.T) {
	for _, r := range requiredApkFloors {
		lines := apkUpgradeArgs(readRepoFile(t, r.dockerfile))
		if len(lines) != 1 {
			t.Errorf("%s has %d `apk add --upgrade` RUN lines, want exactly 1", r.dockerfile, len(lines))
			continue
		}
		if problem := apkFloorMinimumProblem(lines[0], r.pkg, r.min); problem != "" {
			t.Errorf("%s: %s", r.dockerfile, problem)
		}
	}
}

func TestApkFloorMinimumProblem(t *testing.T) {
	args := []string{"'curl>=8.23.0-r0'", "'libssl3>=3.5.10-r0'", "'tiff>=4.7.2-r0'"}
	cases := []struct {
		name string
		pkg  string
		min  string
		want string // substring of the problem; "" means clean
	}{
		{"equal", "libssl3", "3.5.10-r0", ""},
		{"above", "libssl3", "3.5.9-r2", ""},
		{"numeric not lexical", "libssl3", "3.5.9-r0", ""},
		{"below", "libssl3", "3.5.11-r0", "below the required"},
		{"release below", "libssl3", "3.5.10-r1", "below the required"},
		{"missing", "libxml2", "2.13.9-r5", "no floor"},
		{"bad minimum", "libssl3", "three", "unparseable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := apkFloorMinimumProblem(args, c.pkg, c.min)
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("apkFloorMinimumProblem(%s >= %s) = %q, want substring %q", c.pkg, c.min, got, c.want)
			}
		})
	}
}

// TestWebDockerfileApkFloorsWellFormedAndSorted: web/Dockerfile's production
// stage pulls security fixes that the pinned nginx:alpine digest lacks with
// `apk add --upgrade 'pkg>=ver-rN' ...` (see the policy comment above that line).
// The nightly docker-publish trivy gate is the only thing that notices a bad
// floor otherwise, a day after it merged. This asserts the shape, in PR CI:
//
//   - every floor is single-quoted (an unquoted pkg>=1 is a shell redirect to a
//     file named "=1", and the package would silently be installed unfloored);
//   - every floor is `pkg>=version-rN`, a minimum rather than an exact pin
//     (exact pins broke the build on 2026-10-19 when Alpine dropped the revision);
//   - the floors are strictly sorted by package, so the next bump is a one-line
//     diff and a duplicate package cannot hide in the middle of the list.
//
// It does NOT check that a floor is high enough for any CVE, that the version
// exists in the Alpine index, or that the comment table above the line lists the
// same packages: those need the registry or the scanner, which is Trivy's job.
// It fails if it finds no such line, so a rewrite of the Dockerfile cannot turn
// it vacuous.
//
// server/Dockerfile (the server and server-airgap images) is checked the same
// way; its line may also name plain, unfloored packages (ca-certificates, tzdata).
func TestWebDockerfileApkFloorsWellFormedAndSorted(t *testing.T) {
	for _, df := range []string{"web/Dockerfile", "server/Dockerfile"} {
		lines := apkUpgradeArgs(readRepoFile(t, df))
		if len(lines) != 1 {
			t.Errorf("%s has %d `apk add --upgrade` RUN lines, want exactly 1: keep the floors on one line so this check (and a reviewer) sees them all", df, len(lines))
			continue
		}
		if len(lines[0]) == 0 {
			t.Errorf("the `apk add --upgrade` line in %s has no package arguments", df)
			continue
		}
		for _, p := range apkFloorProblems(lines[0]) {
			t.Error(df + ": " + p)
		}
	}
}

// Both directions of the checker on synthetic input: a vacuous checker would
// pass the real Dockerfile above no matter what it contains.
func TestApkFloorProblems(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string // substring of the single expected problem; "" means clean
	}{
		{"sorted", []string{"'brotli-libs>=1.2.1-r0'", "'curl>=8.23.0-r0'", "'libuuid>=2.42.3-r1'", "'musl-utils>=1.2.6-r3'"}, ""},
		{"single", []string{"'tiff>=4.7.2-r0'"}, ""},
		{"plain names after floors", []string{"'libssl3>=3.5.10-r0'", "ca-certificates", "tzdata"}, ""},
		{"unsorted", []string{"'libuuid>=2.42.3-r1'", "'curl>=8.23.0-r0'"}, "not sorted"},
		{"duplicate", []string{"'curl>=8.23.0-r0'", "'curl>=8.24.0-r0'"}, "not sorted"},
		{"unquoted", []string{"libuuid>=2.42.3-r1"}, "malformed"},
		{"exact pin", []string{"'libexpat=2.8.5-r0'"}, "malformed"},
		{"no release", []string{"'tiff>=4.7.2'"}, "malformed"},
		{"no version", []string{"'tiff'"}, "malformed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := apkFloorProblems(c.args)
			switch {
			case c.want == "" && len(got) != 0:
				t.Fatalf("want no problems, got %v", got)
			case c.want != "" && (len(got) != 1 || !strings.Contains(got[0], c.want)):
				t.Fatalf("want one problem containing %q, got %v", c.want, got)
			}
		})
	}
}

func TestApkUpgradeArgsExtraction(t *testing.T) {
	df := "FROM nginx:alpine\n" +
		"RUN apk add --no-cache git\n" + // no --upgrade: not a floor line
		"RUN apk update && apk add --no-cache --upgrade \\\n" +
		"    'curl>=8.23.0-r0' \\\n" +
		"    'libuuid>=2.42.3-r1'\n" +
		"# RUN apk add --upgrade 'commented>=1-r0'\n"
	got := apkUpgradeArgs(df)
	if want := "[['curl>=8.23.0-r0' 'libuuid>=2.42.3-r1']]"; fmt.Sprint(got) != want {
		t.Fatalf("apkUpgradeArgs = %v, want %s", got, want)
	}
}

// apkUpgradeArgs returns, for each logical `RUN ... apk add ... --upgrade ...`
// line of a Dockerfile, the arguments after --upgrade with option flags removed.
func apkUpgradeArgs(dockerfile string) [][]string {
	joined := strings.ReplaceAll(dockerfile, "\\\n", " ")
	var out [][]string
	for _, line := range apkUpgradeRunRE.FindAllString(joined, -1) {
		_, after, _ := strings.Cut(line, "--upgrade")
		// The apk command ends at the next `&&` (server/Dockerfile chains more steps).
		after, _, _ = strings.Cut(after, "&&")
		var args []string
		for f := range strings.FieldsSeq(after) {
			if !strings.HasPrefix(f, "-") {
				args = append(args, f)
			}
		}
		out = append(out, args)
	}
	return out
}

// apkFloorProblems reports every malformed floor and every adjacent pair that is
// not in strictly ascending package order.
func apkFloorProblems(args []string) []string {
	var problems []string
	prev := ""
	for _, a := range args {
		if apkPlainPkgRE.MatchString(a) {
			continue // an unfloored package such as ca-certificates
		}
		m := apkFloorRE.FindStringSubmatch(a)
		if m == nil {
			problems = append(problems, fmt.Sprintf("malformed floor %s: want '<package>>=<version>-r<release>' (single-quoted, a minimum, not an exact pin)", a))
			continue
		}
		if prev != "" && m[1] <= prev {
			problems = append(problems, fmt.Sprintf("floors not sorted by package: %s comes after %s (also catches a duplicate)", m[1], prev))
		}
		prev = m[1]
	}
	return problems
}

// apkFloorMinimumProblem reports why args (the output of apkUpgradeArgs) does not
// carry a floor for pkg at or above min, or "" when it does.
func apkFloorMinimumProblem(args []string, pkg, min string) string {
	want, ok := parseApkVersion(min)
	if !ok {
		return fmt.Sprintf("minimum %q for %s is unparseable (test table bug)", min, pkg)
	}
	for _, a := range args {
		m := apkFloorRE.FindStringSubmatch(a)
		if m == nil || m[1] != pkg {
			continue
		}
		got, ok := parseApkVersion(m[2])
		if !ok {
			return fmt.Sprintf("floor %s has an unparseable version %q", pkg, m[2])
		}
		if apkVersionLess(got, want) {
			return fmt.Sprintf("floor %s>=%s is below the required %s", pkg, m[2], min)
		}
		return ""
	}
	return fmt.Sprintf("no floor for %s (want >= %s): Trivy flagged it in the nightly scan", pkg, min)
}

// parseApkVersion splits "3.5.10-r0" into its numeric components plus the
// release; versions with letters or suffixes are not supported (none of the
// floors use them) and report ok=false rather than comparing wrongly.
func parseApkVersion(v string) ([]int, bool) {
	ver, rel, found := strings.Cut(v, "-r")
	if !found {
		return nil, false
	}
	var out []int
	for _, p := range append(strings.Split(ver, "."), rel) {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func apkVersionLess(a, b []int) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}
