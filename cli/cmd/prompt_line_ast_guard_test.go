package cmd

// promptLine echoes on a terminal. A prompt whose answer is a code, a password, a passphrase or
// another credential must use promptSecretLine / promptPassword instead; #5075 fixed the prompts
// it knew of and missed mfa-reset (#5096). codePrompts() lists the ones that have a behaviour
// test; this guard covers the ones nobody listed.
//
// It parses every non-test file of the package and looks at each call of promptLine:
//   - the prompt text must be built from string literals (a bare literal, fmt.Sprintf with a
//     literal format, or a "+" concatenation); a call whose text it cannot read is refused,
//     except inside promptPassword, which forwards to promptLine("") after printing its own prompt.
//   - none of the literals may name a credential (code, password, passphrase, secret, token, pin).
//
// What it does not see: a prompt that reads through stdinReader().ReadString directly (those are
// y/N confirmations and are listed by the stdin reader audit) and a prompt whose text is a
// variable. The second kind fails the "text must be literal" rule above rather than passing.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var credentialWord = regexp.MustCompile(`(?i)\b(code|codes|password|passphrase|secret|token|pin)\b`)

// promptLineLiteralText collects the string literals under a prompt argument and reports whether
// every leaf of the expression was a literal or a call/concatenation of literals.
func promptLineLiteralText(e ast.Expr) (text string, ok bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", false
		}
		l, lok := promptLineLiteralText(v.X)
		r, rok := promptLineLiteralText(v.Y)
		// "literal" + what + "literal": the variable is a value; the wording is what matters.
		return l + r, lok || rok
	case *ast.CallExpr:
		// fmt.Sprintf("literal format", args...): the format carries the wording; the arguments
		// are values (a config source, a URL), not prompt text.
		sel, isSel := v.Fun.(*ast.SelectorExpr)
		if !isSel || len(v.Args) == 0 {
			return "", false
		}
		if id, isID := sel.X.(*ast.Ident); !isID || id.Name != "fmt" || sel.Sel.Name != "Sprintf" {
			return "", false
		}
		return promptLineLiteralText(v.Args[0])
	case *ast.ParenExpr:
		return promptLineLiteralText(v.X)
	}
	return "", false
}

type promptLineCall struct {
	file, fn string
	line     int
	arg      ast.Expr
}

func collectPromptLineCalls(t *testing.T, files map[string]string) []promptLineCall {
	t.Helper()
	fset := token.NewFileSet()
	var calls []promptLineCall
	for name, src := range files {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			fd, isFn := d.(*ast.FuncDecl)
			if !isFn || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				c, isCall := n.(*ast.CallExpr)
				if !isCall || len(c.Args) != 1 {
					return true
				}
				if id, isID := c.Fun.(*ast.Ident); !isID || id.Name != "promptLine" {
					return true
				}
				calls = append(calls, promptLineCall{name, fd.Name.Name, fset.Position(c.Pos()).Line, c.Args[0]})
				return true
			})
		}
	}
	return calls
}

// promptLineViolations returns one message per promptLine call that is not safe for a prompt
// with a non-credential answer.
func promptLineViolations(t *testing.T, files map[string]string) []string {
	t.Helper()
	var bad []string
	for _, c := range collectPromptLineCalls(t, files) {
		where := c.file + ":" + strconv.Itoa(c.line) + " (" + c.fn + ")"
		text, ok := promptLineLiteralText(c.arg)
		if !ok {
			if c.fn == "promptPassword" {
				continue
			}
			bad = append(bad, where+": prompt text is not a string literal; the guard cannot tell what it reads")
			continue
		}
		if m := credentialWord.FindString(text); m != "" {
			bad = append(bad, where+": promptLine reads "+strconv.Quote(m)+" and echoes on a terminal; use promptSecretLine")
		}
	}
	return bad
}

func readCmdSources(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string, len(paths))
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		files[p] = string(b)
	}
	return files
}

func TestPromptLine_NeverReadsACredential(t *testing.T) {
	files := readCmdSources(t)
	if len(collectPromptLineCalls(t, files)) == 0 {
		t.Fatal("found no promptLine call: the guard is not looking at the right sources")
	}
	if bad := promptLineViolations(t, files); len(bad) > 0 {
		t.Fatalf("promptLine used for a credential:\n  %s", strings.Join(bad, "\n  "))
	}
}

// The guard has to go red on the shapes it exists for, not only stay green on today's tree.
func TestPromptLine_GuardFlagsCredentialPrompts(t *testing.T) {
	cases := map[string]string{
		"literal code": `package cmd
func f() { _, _ = promptLine("Enter your current authenticator (TOTP) code: ") }`,
		"password": `package cmd
func f() { _, _ = promptLine("Admin password: ") }`,
		"concatenated": `package cmd
func f(what string) { _, _ = promptLine("Enter your code to confirm this " + what + ": ") }`,
		"sprintf": `package cmd
import "fmt"
func f(x string) { _, _ = promptLine(fmt.Sprintf("Recovery code for %s: ", x)) }`,
		"variable text": `package cmd
func f(p string) { _, _ = promptLine(p) }`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if bad := promptLineViolations(t, map[string]string{"x.go": src}); len(bad) != 1 {
				t.Fatalf("violations = %v, want exactly one", bad)
			}
		})
	}
	ok := map[string]string{
		"username": `package cmd
func f() { _, _ = promptLine("Username: ") }`,
		"yes/no": `package cmd
import "fmt"
func f(a, b string) { _, _ = promptLine(fmt.Sprintf("Found a server URL (%s): %s\nUse it? [Y/n]: ", a, b)) }`,
		"promptPassword forward": `package cmd
func promptPassword(p string) (string, error) { return promptLine(p) }`,
	}
	for name, src := range ok {
		t.Run("ok/"+name, func(t *testing.T) {
			if bad := promptLineViolations(t, map[string]string{"x.go": src}); len(bad) != 0 {
				t.Fatalf("violations = %v, want none", bad)
			}
		})
	}
}
