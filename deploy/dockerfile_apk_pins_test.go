package deploy

import (
	"fmt"
	"strings"
	"testing"
)

// TestDockerfileApkAddIsPinnedOrIgnored: hadolint DL3018 ("pin versions in apk
// add") is a code-scanning alert a customer's scanner reports. Every package of
// every `apk add` in a Dockerfile either carries a version constraint (the
// `'pkg>=ver-rN'` floors of web/Dockerfile) or the RUN is directly preceded by
// `# hadolint ignore=DL3018` (build-stage tooling, and the plain ca-certificates
// and tzdata of server/Dockerfile: an exact pin breaks the build when Alpine
// drops the revision).
//
// It does NOT run hadolint, check that a constraint names a real Alpine version,
// or judge whether an ignore is justified; it only keeps a new unpinned
// `apk add` from landing without a deliberate, visible decision. It fails if no
// Dockerfile has an `apk add`, so a rewrite cannot turn it vacuous.
func TestDockerfileApkAddIsPinnedOrIgnored(t *testing.T) {
	seen := 0
	for _, df := range repoDockerfiles(t) {
		content := readRepoFile(t, df)
		seen += strings.Count(content, "apk add")
		for _, p := range apkUnpinnedWithoutIgnore(content) {
			t.Errorf("%s: %s", df, p)
		}
	}
	if seen == 0 {
		t.Fatal("no `apk add` found in any Dockerfile; the check would be vacuous")
	}
}

func TestApkUnpinnedWithoutIgnore(t *testing.T) {
	cases := []struct {
		name string
		df   string
		want int
	}{
		{"unpinned no ignore", "FROM alpine\nRUN apk add --no-cache git\n", 1},
		{"unpinned with ignore", "FROM alpine\n# hadolint ignore=DL3018\nRUN apk add --no-cache git\n", 0},
		{"ignore for another rule", "FROM alpine\n# hadolint ignore=DL3008\nRUN apk add --no-cache git\n", 1},
		{"ignore not adjacent", "# hadolint ignore=DL3018\nFROM alpine\nRUN apk add --no-cache git\n", 1},
		{"floored", "FROM alpine\nRUN apk add --no-cache --upgrade 'curl>=8.23.0-r0'\n", 0},
		{"exact pin", "FROM alpine\nRUN apk add --no-cache curl=8.23.0-r0\n", 0},
		{"one plain among floors", "FROM alpine\nRUN apk add --no-cache 'curl>=8.23.0-r0' tzdata && \\\n    rm -rf /sbin/apk\n", 1},
		{"continued floors", "FROM alpine\nRUN apk update && apk add --no-cache \\\n    'curl>=8.23.0-r0' \\\n    'tiff>=4.7.2-r0'\n", 0},
		{"no apk", "FROM alpine\nRUN echo hi\n", 0},
		{"second apk add unpinned", "FROM alpine\nRUN apk add 'a>=1' && apk add git\n", 1},
		{"second apk add pinned", "FROM alpine\nRUN apk add git=1 && apk add 'a>=1'\n", 0},
		{"virtual name is not a package", "FROM alpine\nRUN apk add --virtual .build-deps 'gcc>=14.2.0-r0'\n", 0},
		{"short virtual flag name is not a package", "FROM alpine\nRUN apk add -t .build-deps 'gcc>=14.2.0-r0'\n", 0},
		{"virtual with unpinned package", "FROM alpine\nRUN apk add --virtual .build-deps gcc\n", 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := apkUnpinnedWithoutIgnore(c.df); len(got) != c.want {
				t.Fatalf("got %d problems %v, want %d", len(got), got, c.want)
			}
		})
	}
}

// apkUnpinnedWithoutIgnore returns one problem per `RUN ... apk add` that names a
// package without a version constraint and is not directly preceded by a
// `# hadolint ignore=...DL3018...` comment.
func apkUnpinnedWithoutIgnore(dockerfile string) []string {
	var problems []string
	lines := strings.Split(dockerfile, "\n")
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "RUN ") {
			continue
		}
		start := i
		logical := lines[i]
		for strings.HasSuffix(strings.TrimRight(lines[i], " \t"), "\\") && i+1 < len(lines) {
			i++
			logical = strings.TrimSuffix(strings.TrimRight(logical, " \t"), "\\") + " " + lines[i]
		}
		unpinned := false
		for _, seg := range strings.Split(logical, "apk add")[1:] {
			seg, _, _ = strings.Cut(seg, "&&")
			skipNext := false
			for f := range strings.FieldsSeq(seg) {
				switch {
				case skipNext:
					skipNext = false
				case f == "--virtual" || f == "-t":
					skipNext = true
				case !strings.HasPrefix(f, "-") && !strings.ContainsAny(f, "=<>~"):
					unpinned = true
				}
			}
		}
		if !unpinned {
			continue
		}
		if start > 0 {
			prev := strings.TrimSpace(lines[start-1])
			if strings.HasPrefix(prev, "# hadolint ignore=") && strings.Contains(prev, "DL3018") {
				continue
			}
		}
		problems = append(problems, fmt.Sprintf("line %d: `apk add` has an unpinned package and no `# hadolint ignore=DL3018` directly above it: pin it (`'pkg>=ver-rN'`, see web/Dockerfile) or ignore it with a reason", start+1))
	}
	return problems
}
