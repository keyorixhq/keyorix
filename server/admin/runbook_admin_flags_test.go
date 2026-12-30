package admin

// A runbook line that tells an operator to run `keyorix-server admin <command>
// --flag` with a flag that command does not have fails at the operator's
// terminal with "unknown flag", in the middle of an incident. This guard reads
// the code blocks of docs/operator/*.md and docs/operations/*.md and checks
// every `--flag` of a `keyorix-server admin ...` command against the command's
// real flag set (OPS-RUNBOOKS-TRUTH-1 leftover, PILOT-STARTUP-MSGS-1).
//
// # Where the flag sets come from
//
// The cobra tree of this package itself: rootCmd.Find resolves the words after
// `admin` to a command and Command.Flag looks the flag up among the command's
// own, its parents' persistent (--config, --force) and the helper-registered
// ones (crypto.RegisterPassphraseFlags and its --new-/--old- prefixes). Parsing
// the source for `cmd.Flags().XVar(...)` calls would miss those.
//
// # What it reads
//
// Every fenced block (any language tag) of the two directories' *.md files.
// Lines starting with `#` are comments; a backslash continuation is joined; a
// leading `$ ` prompt is dropped. An invocation is a token whose base name is
// keyorix-server (not one written as an inline `code span`, which in a block is
// recorded output quoting a command) followed by `admin`; the command words
// are the lowercase words
// after it, the flags are the `--name` tokens up to the next `|`, `;`, `&&`,
// `||` or redirection.
//
// # What it does not read
//
//   - Inline code spans and prose: a flag named outside a block is not checked.
//   - *.txt transcripts (recorded output of an older binary).
//   - Short flags (-h), the value of a flag, and positional arguments.
//   - Whether the flag makes sense with the other flags of the line.
//   - `admin version` / `admin --version`: answered before cobra.
//   - A line whose command words do not resolve to a command (the command-name
//     guard TestDocsOnlyUseExistingKeyorixCommands reports those).
//   - Another binary's flags on the same line after a pipe.
//
// Report-only on the first day (docs/guard-rollout.d/TestRunbookAdminFlagsAreDefined.tsv).

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

var (
	runbookWordRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	runbookFlagRe = regexp.MustCompile(`^--([a-z][a-z0-9-]*)(?:=.*)?$`)
)

// runbookInvocation is one `keyorix-server admin ...` command of a code block.
type runbookInvocation struct {
	line  int
	words []string // the command words after `admin`
	flags []string // the --flag names, without the dashes
	text  string
}

// runbookInvocations returns the admin invocations of the fenced blocks of doc.
func runbookInvocations(doc string) []runbookInvocation {
	var out []runbookInvocation
	var (
		inFence bool
		fence   string
		joined  string
		start   int
	)
	flush := func() {
		if joined == "" {
			return
		}
		for _, inv := range parseRunbookLine(joined) {
			inv.line = start
			out = append(out, inv)
		}
		joined = ""
	}
	for i, raw := range strings.Split(doc, "\n") {
		trim := strings.TrimSpace(raw)
		if m := strings.TrimLeft(trim, "`~"); strings.HasPrefix(trim, "```") || strings.HasPrefix(trim, "~~~") {
			marker := trim[:len(trim)-len(m)]
			switch {
			case !inFence:
				inFence, fence = true, marker
			case strings.HasPrefix(marker, fence) && m == "":
				flush()
				inFence = false
			}
			continue
		}
		if !inFence {
			continue
		}
		if joined == "" {
			if strings.HasPrefix(trim, "#") {
				continue
			}
			start = i + 1
		}
		if cont, ok := strings.CutSuffix(trim, "\\"); ok {
			joined += cont + " "
			continue
		}
		joined += trim
		flush()
	}
	flush()
	return out
}

// parseRunbookLine returns the invocations on one joined command line.
func parseRunbookLine(line string) []runbookInvocation {
	line = strings.TrimPrefix(line, "$ ")
	toks := strings.Fields(line)
	var out []runbookInvocation
	for j := 0; j+1 < len(toks); j++ {
		if strings.HasPrefix(toks[j], "`") {
			continue // an inline code span in recorded output, not a command
		}
		bin := strings.Trim(toks[j], "\"'(")
		if path.Base(bin) != "keyorix-server" || toks[j+1] != "admin" {
			continue
		}
		inv := runbookInvocation{text: line}
		k := j + 2
		for ; k < len(toks) && runbookWordRe.MatchString(toks[k]); k++ {
			inv.words = append(inv.words, toks[k])
		}
		for ; k < len(toks); k++ {
			t := toks[k]
			if t == "|" || t == ";" || t == "&&" || t == "||" || strings.HasPrefix(t, ">") || strings.HasPrefix(t, "2>") || strings.HasPrefix(t, "&>") {
				break
			}
			if m := runbookFlagRe.FindStringSubmatch(strings.Trim(t, "`\"')")); m != nil {
				inv.flags = append(inv.flags, m[1])
			}
		}
		out = append(out, inv)
	}
	return out
}

// runbookFlagFindings checks every admin invocation in the code blocks of doc
// (named rel in messages) against the cobra tree. It returns how many
// invocations and flags it checked and one message per undefined flag.
func runbookFlagFindings(rel, doc string) (invocations, flags int, findings []string) {
	for _, inv := range runbookInvocations(doc) {
		if len(inv.words) > 0 && inv.words[0] == "version" {
			continue
		}
		cmd, _, err := rootCmd.Find(inv.words)
		if err != nil || cmd == nil {
			continue // not a command: TestDocsOnlyUseExistingKeyorixCommands reports it
		}
		invocations++
		for _, name := range inv.flags {
			flags++
			if name == "help" || cmd.Flag(name) != nil {
				continue
			}
			findings = append(findings, fmt.Sprintf("%s:%d: `%s` has no flag --%s (fix the runbook): %s", rel, inv.line, cmd.CommandPath(), name, inv.text))
		}
	}
	return invocations, flags, findings
}

func TestRunbookAdminFlagsAreDefined(t *testing.T) {
	g := guardrules.Rollout(t)
	root := srcpath.RepoRoot()

	var files []string
	for _, dir := range []string{"docs/operator", "docs/operations"} {
		m, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(dir), "*.md"))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	sort.Strings(files)
	if len(files) < 20 {
		g.Fatalf("found only %d runbooks under docs/operator and docs/operations: the scan root moved", len(files))
	}

	checked, invocations := 0, 0
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // repo-relative runbook path
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, f)
		rel = filepath.ToSlash(rel)
		inv, flags, findings := runbookFlagFindings(rel, string(b))
		invocations += inv
		checked += flags
		for _, msg := range findings {
			g.Errorf("%s", msg)
		}
	}
	if invocations < 80 || checked < 120 {
		g.Fatalf("parsed only %d admin invocations and %d flags from the runbooks: the extraction is broken", invocations, checked)
	}
	g.Logf("%d runbooks scanned, %d admin invocations, %d flags checked against the cobra tree", len(files), invocations, checked)
}

// The extraction itself, on a block that has each shape the runbooks use: a
// known-bad flag must be reported, the shapes that must not trigger must not.
func TestRunbookAdminFlagExtraction(t *testing.T) {
	doc := "prose `keyorix-server admin backup --nope` is not a block\n" +
		"```bash\n" +
		"# keyorix-server admin backup --comment-flag\n" +
		"$ ./keyorix-server admin restore \\\n" +
		"    --input b.tar.gz --bogus-flag=1 | tee out --not-ours\n" +
		"docker compose exec backend keyorix-server admin migrate --config k.yaml && echo --after\n" +
		"```\n"
	got := runbookInvocations(doc)
	if len(got) != 2 {
		t.Fatalf("want 2 invocations, got %d: %+v", len(got), got)
	}
	if want := []string{"restore"}; strings.Join(got[0].words, " ") != strings.Join(want, " ") {
		t.Errorf("words = %v, want %v", got[0].words, want)
	}
	if want := "input bogus-flag"; strings.Join(got[0].flags, " ") != want {
		t.Errorf("flags = %v, want %q (stops at the pipe)", got[0].flags, want)
	}
	if want := "config"; strings.Join(got[1].flags, " ") != want {
		t.Errorf("flags = %v, want %q (stops at &&)", got[1].flags, want)
	}
	// The guard must go red on the bad flag, and only on it: --input and the
	// inherited --config are defined, the migrate line is clean.
	invs, flags, findings := runbookFlagFindings("doc.md", doc)
	if invs != 2 || flags != 3 {
		t.Errorf("checked %d invocations and %d flags, want 2 and 3", invs, flags)
	}
	if len(findings) != 1 || !strings.Contains(findings[0], "admin restore") || !strings.Contains(findings[0], "--bogus-flag") {
		t.Errorf("want exactly one finding, the undefined --bogus-flag of `admin restore`; got %q", findings)
	}
}
