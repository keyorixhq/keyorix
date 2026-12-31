// sdks_page_commands_test.go -- the web console's "SDKs & CLI" page
// (web/src/pages/integrations/SdksPage.tsx, its strings in sdksContent.ts) shows
// `keyorix ...` commands a developer copies as they are, and names CLI flags in its
// prose ("add --interactive"). This is the CLI-side half of that page's guard; the
// web-side half (web/src/pages/integrations/__tests__/sdksPageGuard.test.tsx) checks
// the page against docs/sdks.md and for passwords and plain-http URLs.
//
// What it checks:
//   - every `keyorix <command> ...` inside a string literal of those two files
//     resolves to a real command, and each of its `--flags` exists on it
//     (assertInvocationsResolve, shared with the QUICK_START.md guard);
//   - every other `--flag` the page source names exists on at least one of the
//     commands the page invokes;
//   - a `secret create` shown without --project/--environment is followed only by a
//     `run --env development`: that create stores into the default project's first
//     environment, which system init seeds as development, so a `run --env production`
//     after it fails with "secret not found" (the page shipped exactly that pair).
//
// cli/cmd/testdata/sdks_page_bad/ holds the guard's own negative inputs: one page-source
// stand-in that must pass and one per rule above that must be rejected
// (TestSdksPageGuardRejectsBadFixtures).
//
// What it does not check: that the commands succeed against a server (the PR that
// added this guard ran them against a server built from main), flag values beyond
// --env, or commands built at runtime rather than written as literals.
package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var sdksPageSources = []string{
	"web/src/pages/integrations/SdksPage.tsx",
	"web/src/pages/integrations/sdksContent.ts",
}

// sdksPageKeyorixRe matches `keyorix <word> ...` up to the end of the enclosing
// string literal or line: a quote, a backtick, a newline or a backslash (an escaped
// character; \n is turned into a newline first). `keyorix-sdks`, `keyorix.login(` and
// `keyorix = require(` do not match: the word must follow a single space.
var sdksPageKeyorixRe = regexp.MustCompile("\\bkeyorix ([a-z][a-z-]*(?: [^'\"`\\n\\\\]*)?)")

// sdksPageFlagRe matches a --flag after whitespace, a quote or a tag end; CSS custom
// properties (var(--border)) are preceded by "(" and do not match.
var sdksPageFlagRe = regexp.MustCompile(`(?:^|[\s>'"])--([a-z][a-z-]*)`)

// sdksPageInvocations returns the tokenized `keyorix ...` invocations and every
// `--flag` name the given repo-relative files contain.
func sdksPageInvocations(t testing.TB, relFiles []string) (invocations [][]string, flags []string) {
	t.Helper()
	for _, rel := range relFiles {
		path := filepath.Join(repoRoot(t), rel)
		b, err := os.ReadFile(path) // #nosec G304 -- fixed repo-relative paths
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		// A literal's \n is a line break on the page; make it one here too, so the
		// next line's `keyorix` starts at a word boundary.
		src := strings.ReplaceAll(string(b), `\n`, "\n")
		for _, m := range sdksPageKeyorixRe.FindAllStringSubmatch(src, -1) {
			if toks := tokenize(m[1]); len(toks) > 0 {
				invocations = append(invocations, toks)
			}
		}
		for _, m := range sdksPageFlagRe.FindAllStringSubmatch(src, -1) {
			flags = append(flags, m[1])
		}
	}
	return invocations, flags
}

// flagValue returns the value given for --name in toks ("--name v" or "--name=v").
func flagValue(toks []string, name string) (string, bool) {
	for i, tk := range toks {
		if v, ok := strings.CutPrefix(tk, "--"+name+"="); ok {
			return v, true
		}
		if tk == "--"+name && i+1 < len(toks) {
			return toks[i+1], true
		}
	}
	return "", false
}

func checkSdksPageCommands(t testing.TB, relFiles []string) {
	t.Helper()
	invocations, flags := sdksPageInvocations(t, relFiles)
	source := strings.Join(relFiles, ", ")
	// install is a curl line; login, secret create and run are the page's three steps.
	if len(invocations) < 3 {
		t.Fatalf("extracted only %d `keyorix ...` invocations from %s; expected at least 3 (login, "+
			"secret create, run). The page lost its CLI steps or this extractor has drifted.", len(invocations), source)
	}
	assertInvocationsResolve(t, rootCmd, invocations, source)

	for _, name := range flags {
		if cobraBuiltinFlags[name] {
			continue
		}
		found := slices.ContainsFunc(invocations, func(toks []string) bool {
			cmd, _, err := rootCmd.Find(toks)
			return err == nil && cmd != rootCmd && lookupFlag(cmd, name) != nil
		})
		if !found {
			t.Errorf("%s names `--%s`, but none of the commands the page shows has that flag.", source, name)
		}
	}

	createsInDefaultEnv := slices.ContainsFunc(invocations, func(toks []string) bool {
		_, hasProject := flagValue(toks, "project")
		_, hasEnv := flagValue(toks, "environment")
		return len(toks) >= 2 && toks[0] == "secret" && toks[1] == "create" && !hasProject && !hasEnv
	})
	if !createsInDefaultEnv {
		return
	}
	for _, toks := range invocations {
		if len(toks) == 0 || toks[0] != "run" {
			continue
		}
		env, ok := flagValue(toks, "env")
		if !ok {
			env = lookupFlag(runCmd, "env").DefValue
		}
		if env != "development" {
			t.Errorf("%s creates a secret without --project/--environment (it lands in the default "+
				"project's development environment) and then shows `keyorix run --env %s`, which "+
				"will not find it.", source, env)
		}
	}
}

// TestSdksPageCommandsExist is the guard described in this file's header.
// Deliberately NOT t.Parallel() -- see TestQuickStartCommandsExist's comment.
func TestSdksPageCommandsExist(t *testing.T) {
	checkSdksPageCommands(t, sdksPageSources)
}

// sdksPageRecorder is the testing.TB checkSdksPageCommands reports to when a test wants to
// see what the guard says about a bad input instead of failing itself. Fatalf ends the
// goroutine the check runs in, as it would end a test.
type sdksPageRecorder struct {
	testing.TB
	msgs []string
}

func (r *sdksPageRecorder) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

func (r *sdksPageRecorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}

// sdksPageFixtureDir is repo-relative, like sdksPageSources. The fixtures are .txt files
// shaped like sdksContent.ts so that nothing else in the tree picks them up.
const sdksPageFixtureDir = "cli/cmd/testdata/sdks_page_bad/"

// TestSdksPageGuardRejectsBadFixtures proves the guard is not vacuous: the same
// checkSdksPageCommands that reads the real page must reject a page source with a command
// that does not exist, a flag the command does not have, a prose flag no shown command
// has, and the create-then-run --env production pair, each with the message that rule
// produces. good.txt (same shape, everything valid) must produce none, so a red result
// cannot come from the extractor or the harness.
// Deliberately NOT t.Parallel() -- see TestQuickStartCommandsExist's comment.
func TestSdksPageGuardRejectsBadFixtures(t *testing.T) {
	for _, tc := range []struct {
		file string
		want string // empty for the control
	}{
		{"good.txt", ""},
		{"unknown_command.txt", "documents `keyorix secret frobnicate`, which is not a command"},
		{"unknown_flag.txt", "uses `--no-such-flag-in-run` with `keyorix run`, but that command has no such flag"},
		{"unknown_prose_flag.txt", "names `--no-such-prose-flag`, but none of the commands the page shows has that flag"},
		{"env_mismatch.txt", "then shows `keyorix run --env production`, which will not find it"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			rec := &sdksPageRecorder{TB: t}
			done := make(chan struct{})
			go func() {
				defer close(done)
				checkSdksPageCommands(rec, []string{sdksPageFixtureDir + tc.file})
			}()
			<-done
			if tc.want == "" {
				if len(rec.msgs) != 0 {
					t.Fatalf("the guard rejected the good page source: %q", rec.msgs)
				}
				return
			}
			if !slices.ContainsFunc(rec.msgs, func(msg string) bool { return strings.Contains(msg, tc.want) }) {
				t.Errorf("the guard did not report %q for %s; it said %q", tc.want, tc.file, rec.msgs)
			}
		})
	}
}
