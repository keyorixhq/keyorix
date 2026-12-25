package demo_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

// TestDemoScriptsOnlyUseRealCLIFlags checks every `keyorix ...`, `"$CLI_BIN" ...` and
// `scn_cli_as <user> ...` invocation in scripts/demo/*.sh and scripts/e2e/*.sh against the
// REAL CLI: it builds cli/ once and asks the binary itself (`<path> --help`) which
// subcommands and flags each command path accepts. Nothing is hand-listed: the command tree,
// the flag sets and the variable names that hold the CLI binary (any NAME="…/keyorix"
// assignment in the scanned scripts) are all derived.
//
// A flag counts as known only if `--help` lists it. A HIDDEN flag or a removed-flag stub is
// therefore unknown, which is the case that bit the demo: cobra still parses
// `user delete --by` (cli/cmd/user.go keeps a hidden stub that exits 2 with "--by was
// removed in 0.98.0"), but --help does not list it, so a script that passes it is reported.
// The same goes for a renamed or removed subcommand ("unknown command").
//
// What the extractor cannot see (it reports nothing for these, so they need another guard):
//   - heredoc bodies (skipped on purpose: they hold other languages, e.g. python);
//   - variables in command or flag position ("$CLI" "$sub", --"$flag", "${args[@]}"), eval,
//     and CLI binaries reached through a name that is not assigned from a path ending in
//     /keyorix (other scripts, functions that wrap the CLI);
//   - full-line comments (skipped), and invocations built across a quoted multi-line string;
//   - flags that follow a positional argument which looks like a subcommand of a group
//     command (the path walk stops there, flags are still checked against the command found);
//   - values: only the command path and the flag NAMES are checked, never a flag's value or
//     the exit status or text the CLI prints (that is the changelog sweep, item 3);
//   - nested directories: only the top level of scripts/demo and scripts/e2e is scanned
//     (scripts/e2e/*.sh holds no CLI call today, only keyorix-server, a different binary).
//
// Prose that names a command inside a quoted string ("... CLI: keyorix anomalies list
// --unacknowledged") is checked too, because a printed hint is a promise to the audience;
// but only when the word after `keyorix` is a real top-level command, otherwise it is
// ordinary prose and is logged as skipped, never silently dropped.

var (
	cliBuildOnce sync.Once
	cliBuildPath string
	cliBuildErr  error
	cliBuildDir  string
)

// TestMain removes the directory cliBinary built the CLI into, once every test is done.
func TestMain(m *testing.M) {
	code := m.Run()
	if cliBuildDir != "" {
		_ = os.RemoveAll(cliBuildDir)
	}
	os.Exit(code)
}

// cliBinary builds cli/ (a separate module, outside go.work) into a directory that outlives
// the first test, once per test binary (TestMain removes it). It skips with an explicit reason only when the Go
// toolchain is absent.
func cliBinary(t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("Go toolchain not found in PATH: cannot build cli/ to check the demo scripts' flags against it")
	}
	cliBuildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "demo-cli-guard-")
		if err != nil {
			cliBuildErr = err
			return
		}
		cliBuildDir = dir
		out := filepath.Join(dir, "keyorix")
		cmd := exec.Command(goBin, "build", "-o", out, ".")
		cmd.Dir = filepath.Join("..", "..", "cli")
		cmd.Env = append(os.Environ(), "GOWORK=off")
		if b, err := cmd.CombinedOutput(); err != nil {
			cliBuildErr = fmt.Errorf("go build ./cli: %v\n%s", err, b)
			return
		}
		cliBuildPath = out
	})
	if cliBuildErr != nil {
		t.Fatal(cliBuildErr)
	}
	return cliBuildPath
}

// helpInfo is what one `keyorix <path> --help` page says the command accepts.
type helpInfo struct {
	subs  map[string]bool // names under "Available Commands" (and any command group heading)
	long  map[string]bool // --name
	short map[byte]bool   // -n
}

type cliHelp struct {
	t     *testing.T
	bin   string
	cache map[string]*helpInfo
}

func newCLIHelp(t *testing.T, bin string) *cliHelp {
	return &cliHelp{t: t, bin: bin, cache: map[string]*helpInfo{}}
}

var (
	reHelpHeading = regexp.MustCompile(`^[A-Z][A-Za-z ]*:$`)
	reHelpCmd     = regexp.MustCompile(`^  ([a-z][a-z0-9-]*)(?:\s|$)`)
	reHelpFlag    = regexp.MustCompile(`^\s+(?:-([A-Za-z]), )?--([A-Za-z0-9][A-Za-z0-9-]*)`)
)

func (c *cliHelp) help(path []string) *helpInfo {
	key := strings.Join(path, " ")
	if h, ok := c.cache[key]; ok {
		return h
	}
	cmd := exec.Command(c.bin, append(append([]string{}, path...), "--help")...)
	cmd.Env = append(os.Environ(), "HOME="+c.t.TempDir(), "NO_COLOR=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		c.t.Fatalf("keyorix %s --help: %v\n%s", key, err, out)
	}
	h := parseHelp(string(out))
	c.cache[key] = h
	return h
}

func parseHelp(out string) *helpInfo {
	h := &helpInfo{subs: map[string]bool{}, long: map[string]bool{}, short: map[byte]bool{}}
	section := ""
	sawUsage := false
	for ln := range strings.SplitSeq(out, "\n") {
		if reHelpHeading.MatchString(ln) {
			head := strings.TrimSuffix(ln, ":")
			switch head {
			case "Usage":
				sawUsage = true
				section = ""
			case "Flags", "Global Flags":
				section = "flags"
			case "Examples", "Aliases", "Additional help topics", "Additional Help Topics":
				section = ""
			default:
				if sawUsage {
					section = "cmds"
				}
			}
			continue
		}
		if strings.TrimSpace(ln) == "" {
			section = ""
			continue
		}
		switch section {
		case "cmds":
			if m := reHelpCmd.FindStringSubmatch(ln); m != nil {
				h.subs[m[1]] = true
			}
		case "flags":
			if m := reHelpFlag.FindStringSubmatch(ln); m != nil {
				h.long[m[2]] = true
				if m[1] != "" {
					h.short[m[1][0]] = true
				}
			}
		}
	}
	return h
}

// invocation is one CLI call found in a script; words are the tokens after the CLI name.
type invocation struct {
	file  string
	line  int
	kind  string // "scn_cli_as", "var" ($CLI_BIN style) or "keyorix" (bare word)
	prose bool   // inside a quoted string: a printed hint, not a command that runs
	text  string
	words []string
}

type logicalLine struct {
	no   int
	text string
}

var reHeredoc = regexp.MustCompile(`(?:^|[^<])<<-?[ \t]*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)

// logicalLines joins backslash continuations and drops full-line comments and heredoc bodies.
func logicalLines(src string) []logicalLine {
	var out []logicalLine
	raw := strings.Split(src, "\n")
	for i := 0; i < len(raw); i++ {
		start := i + 1
		text := raw[i]
		for strings.HasSuffix(strings.TrimRight(text, " \t"), `\`) && i+1 < len(raw) {
			text = strings.TrimSuffix(strings.TrimRight(text, " \t"), `\`) + " " + strings.TrimSpace(raw[i+1])
			i++
		}
		if strings.HasPrefix(strings.TrimSpace(text), "#") {
			continue
		}
		out = append(out, logicalLine{start, text})
		if m := reHeredoc.FindStringSubmatch(text); m != nil {
			for i+1 < len(raw) {
				i++
				if strings.TrimSpace(strings.TrimLeft(raw[i], "\t")) == m[1] {
					break
				}
			}
		}
	}
	return out
}

// ctxAt returns the shell context at byte offset idx of line: 0 for command position (top
// level or inside $( ) / ( )), a quote character while inside that quote, '#' after a
// trailing comment.
func ctxAt(line string, idx int) byte {
	stack := []byte{0}
	for i := 0; i < idx && i < len(line); i++ {
		top := stack[len(stack)-1]
		c := line[i]
		switch top {
		case '\'':
			if c == '\'' {
				stack = stack[:len(stack)-1]
			}
		case '"':
			switch {
			case c == '\\':
				i++
			case c == '"':
				stack = stack[:len(stack)-1]
			case c == '$' && i+1 < len(line) && line[i+1] == '(':
				stack = append(stack, 0)
				i++
			}
		default:
			switch {
			case c == '\\':
				i++
			case c == '"' || c == '\'':
				stack = append(stack, c)
			case c == '(':
				stack = append(stack, 0)
			case c == ')' && len(stack) > 1:
				stack = stack[:len(stack)-1]
			case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') && len(stack) == 1:
				return '#'
			}
		}
	}
	return stack[len(stack)-1]
}

var (
	reAssign  = regexp.MustCompile(`(?:^|;)[ \t]*(?:export[ \t]+|local[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=["']?[^\s"';]*/keyorix\}?["']?[ \t]*(?:;|$)`)
	reScn     = regexp.MustCompile(`\bscn_cli_as[ \t]+\S+[ \t]+`)
	reBare    = regexp.MustCompile(`(?:^|[^\w./$-])(keyorix)[ \t]+([a-z][a-z0-9-]*)`)
	reTerm    = regexp.MustCompile(`^(?:[0-9]*[<>]|[|&;)]|\])`)
	reFlag    = regexp.MustCompile(`^(--?)([A-Za-z][A-Za-z0-9-]*)`)
	reWord    = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	quoteTrim = "\"'"
)

// derivedCLIVars returns the names assigned from a path that ends in /keyorix.
func derivedCLIVars(srcs map[string]string) []string {
	seen := map[string]bool{}
	for _, src := range srcs {
		for _, ll := range logicalLines(src) {
			for _, m := range reAssign.FindAllStringSubmatch(ll.text, -1) {
				seen[m[1]] = true
			}
		}
	}
	var vars []string
	for v := range seen {
		vars = append(vars, v)
	}
	sort.Strings(vars)
	return vars
}

// argWords returns the tokens of rest that belong to the command: it stops at a pipe,
// redirection, `;`, `&&`/`||`, a `)` that closes an enclosing $( ), and, for prose, at the
// token that closes the surrounding quote.
func argWords(rest string, quote byte) []string {
	var words []string
	depth := 0
	for tok := range strings.FieldsSeq(rest) {
		if reTerm.MatchString(tok) {
			break
		}
		stop := false
		var head strings.Builder
		for j := 0; j < len(tok); j++ {
			ch := tok[j]
			if quote != 0 && ch == quote {
				stop = true
				break
			}
			if ch == '(' {
				depth++
			} else if ch == ')' {
				if depth == 0 {
					stop = true
					break
				}
				depth--
			} else if ch == ';' && depth == 0 {
				stop = true
				break
			}
			head.WriteByte(ch)
		}
		if s := head.String(); s != "" {
			words = append(words, s)
		}
		if stop {
			break
		}
	}
	return words
}

func extractInvocations(file, src string, vars []string) []invocation {
	var reVar *regexp.Regexp
	if len(vars) > 0 {
		reVar = regexp.MustCompile(`(?:^|[^\w./$-])(["']?\$\{?(?:` + strings.Join(vars, "|") + `)\}?["']?)[ \t]+`)
	}
	var out []invocation
	add := func(ll logicalLine, kind string, idx, restFrom int) {
		ctx := ctxAt(ll.text, idx)
		if ctx == '#' {
			return
		}
		prose := ctx == '"' || ctx == '\''
		if prose && kind != "keyorix" {
			return // "CLI $CLI not found": a variable inside text, not a call
		}
		var quote byte
		if prose {
			quote = ctx
		}
		out = append(out, invocation{file: file, line: ll.no, kind: kind, prose: prose,
			text: strings.TrimSpace(ll.text), words: argWords(ll.text[restFrom:], quote)})
	}
	for _, ll := range logicalLines(src) {
		for _, m := range reScn.FindAllStringIndex(ll.text, -1) {
			add(ll, "scn_cli_as", m[0], m[1])
		}
		if reVar != nil {
			for _, m := range reVar.FindAllStringSubmatchIndex(ll.text, -1) {
				add(ll, "var", m[2], m[1])
			}
		}
		for _, m := range reBare.FindAllStringSubmatchIndex(ll.text, -1) {
			add(ll, "keyorix", m[2], m[4]) // rest starts at the word after `keyorix`
		}
	}
	return out
}

// check validates one invocation and returns the problems found. skipped is true for prose
// that merely contains the word keyorix.
func (c *cliHelp) check(inv invocation) (problems []string, skipped bool) {
	path := []string{}
	h := c.help(path)
	if inv.prose && len(inv.words) > 0 && !h.subs[strings.Trim(inv.words[0], quoteTrim)] {
		return nil, true
	}
	descending, sawFlag := true, false
	var flags []string
	for _, w := range inv.words {
		if w == "--" {
			break
		}
		if reFlag.MatchString(strings.TrimLeft(w, quoteTrim)) {
			sawFlag = true
			flags = append(flags, strings.TrimLeft(w, quoteTrim))
			continue
		}
		if !descending {
			continue
		}
		word := strings.Trim(w, quoteTrim)
		if h.subs[word] {
			path = append(path, word)
			h = c.help(path)
			continue
		}
		if len(h.subs) > 0 && !sawFlag && reWord.MatchString(word) {
			// The flags belong to a command that does not exist: do not judge them.
			return []string{fmt.Sprintf("unknown command %q: `keyorix %s` has no such subcommand in --help", word, strings.TrimSpace(strings.Join(path, " ")))}, false
		}
		descending = false
	}
	where := "keyorix " + strings.Join(path, " ")
	for _, f := range flags {
		m := reFlag.FindStringSubmatch(f)
		name := m[2]
		if m[1] == "--" {
			if !h.long[name] {
				problems = append(problems, fmt.Sprintf("flag --%s is not listed by `%s --help` (removed, renamed or hidden)", name, strings.TrimSpace(where)))
			}
			continue
		}
		for i := 0; i < len(name); i++ {
			if !h.short[name[i]] {
				problems = append(problems, fmt.Sprintf("flag -%c is not listed by `%s --help`", name[i], strings.TrimSpace(where)))
			}
		}
	}
	return problems, false
}

func readScripts(t *testing.T) map[string]string {
	t.Helper()
	srcs := map[string]string{}
	for _, g := range []struct{ glob, name string }{
		{"*.sh", "scripts/demo/"},
		{filepath.Join("..", "e2e", "*.sh"), "scripts/e2e/"},
	} {
		files, err := filepath.Glob(g.glob)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			srcs[g.name+filepath.Base(f)] = string(b)
		}
	}
	return srcs
}

func TestDemoScriptsOnlyUseRealCLIFlags(t *testing.T) {
	bin := cliBinary(t)
	srcs := readScripts(t)
	vars := derivedCLIVars(srcs)
	if len(vars) == 0 {
		t.Fatal("no variable holding the CLI binary was derived from the scripts: the extractor is blind")
	}
	files := make([]string, 0, len(srcs))
	for f := range srcs {
		files = append(files, f)
	}
	sort.Strings(files)

	ch := newCLIHelp(t, bin)
	kinds := map[string]int{}
	var problems, skipped []string
	total := 0
	for _, f := range files {
		for _, inv := range extractInvocations(f, srcs[f], vars) {
			ps, skip := ch.check(inv)
			if skip {
				skipped = append(skipped, fmt.Sprintf("%s:%d: %s", inv.file, inv.line, inv.text))
				continue
			}
			total++
			kinds[inv.kind]++
			for _, p := range ps {
				problems = append(problems, fmt.Sprintf("%s:%d: %s\n      %s", inv.file, inv.line, p, inv.text))
			}
		}
	}
	t.Logf("checked %d invocations in %d scripts (%v); CLI variables derived: %v; prose mentions skipped (not followed by a top-level command): %d",
		total, len(files), kinds, vars, len(skipped))
	for _, s := range skipped {
		t.Logf("skipped prose: %s", s)
	}
	if kinds["scn_cli_as"] == 0 || kinds["var"] == 0 {
		t.Fatalf("the extractor found no scn_cli_as or no $CLI-variable invocation (%v): it is blind", kinds)
	}
	if len(problems) > 0 {
		t.Errorf("%d script invocation(s) do not match the real CLI:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
}

// The guard is only worth having if it fails on the real failure: the removed --by flag that
// cobra still parses but --help hides.
func TestCLIFlagGuard_FlagsTheHiddenRemovedByStub(t *testing.T) {
	ch := newCLIHelp(t, cliBinary(t))
	run := func(line string) []string {
		var all []string
		for _, inv := range extractInvocations("x.sh", line, []string{"CLI_BIN"}) {
			ps, _ := ch.check(inv)
			all = append(all, ps...)
		}
		return all
	}
	bad := run(`scn_cli_as admin user delete --id "$uid" --by admin@keyorix.demo --force >/dev/null 2>&1`)
	if len(bad) != 1 || !strings.Contains(bad[0], "--by") {
		t.Fatalf("want exactly the --by problem, got %q", bad)
	}
	if got := run(`scn_cli_as admin user delete --id "$uid" --force >/dev/null 2>&1`); len(got) != 0 {
		t.Fatalf("a valid delete must pass, got %q", got)
	}
	if got := run(`  "$CLI_BIN" user delete --id 3 --by x`); len(got) != 1 || !strings.Contains(got[0], "--by") {
		t.Fatalf("the $CLI_BIN form must be checked too, got %q", got)
	}
	if got := run(`keyorix user remove --id 3`); len(got) != 1 || !strings.Contains(got[0], "unknown command") {
		t.Fatalf("a removed subcommand must be reported, got %q", got)
	}
}

// The extractor's own cases, so a regex change that makes it blind fails here and not silently.
func TestCLIFlagGuard_ExtractorCases(t *testing.T) {
	src := strings.Join([]string{
		`# keyorix user delete --by nobody   (comment: ignored)`,
		`CLI_BIN="$REPO_ROOT/bin/keyorix"`,
		`"$CLI_BIN" secret create --name x \`,
		`   --project 1 >/dev/null`,
		`uid="$(scn_cli_as admin user list | awk '{print $1}')"`,
		`out="$(scn_cli_as alice secret get --id 1)" || true`,
		`scn_info "hint: keyorix audit logs --limit 5"`,
		`scn_info "keyorix is a secrets manager"`,
		`cat <<EOF`,
		`keyorix user delete --by inside-heredoc`,
		`EOF`,
		`SERVER_BIN="$REPO_ROOT/bin/keyorix-server"`,
		`"$SERVER_BIN" admin init --whatever`,
	}, "\n")
	vars := derivedCLIVars(map[string]string{"x.sh": src})
	if len(vars) != 1 || vars[0] != "CLI_BIN" {
		t.Fatalf("derived CLI variables = %v, want [CLI_BIN] (keyorix-server is another binary)", vars)
	}
	var got []string
	for _, inv := range extractInvocations("x.sh", src, vars) {
		got = append(got, fmt.Sprintf("%s|%v|%s", inv.kind, inv.prose, strings.Join(inv.words, " ")))
	}
	want := []string{
		"var|false|secret create --name x --project 1",
		"scn_cli_as|false|user list",
		"scn_cli_as|false|secret get --id 1",
		"keyorix|true|audit logs --limit 5",
		"keyorix|true|is a secrets manager",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("extracted:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
