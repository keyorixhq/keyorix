package sqltenant

import (
	"strconv"
	"strings"
)

type tokKind int

const (
	tIdent tokKind = iota
	tString
	tNumber
	tParam
	tPunct
)

type token struct {
	kind   tokKind
	text   string // identifiers lowercased and unquoted; punctuation as written
	quoted bool   // identifier was quoted: never a keyword
	param  int    // 1-based ordinal of a bind parameter
}

func (t token) is(kw string) bool { return t.kind == tIdent && !t.quoted && t.text == kw }
func (t token) isPunct(p string) bool {
	return t.kind == tPunct && t.text == p
}

// tokenize is a small SQL lexer: enough to find keywords, identifiers, bind
// parameters and parentheses. It understands the quoting of both dialects the tests
// use (double quotes, backticks, single-quoted strings with doubled quotes, `--` and
// block comments, ?, $n and :name parameters). It never fails: an unterminated
// construct simply ends the token stream, and the classifier then sees a statement
// it cannot decide.
func tokenize(sql string) []token {
	var out []token
	n := len(sql)
	seq := 0
	for i := 0; i < n; {
		c := sql[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';':
			i++
		case c == '-' && i+1 < n && sql[i+1] == '-':
			for i < n && sql[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && sql[i+1] == '*':
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				return out
			}
			i += end + 4
		case c == '\'':
			j := i + 1
			for j < n {
				if sql[j] == '\'' {
					if j+1 < n && sql[j+1] == '\'' {
						j += 2
						continue
					}
					break
				}
				j++
			}
			if j >= n {
				return out
			}
			out = append(out, token{kind: tString, text: sql[i : j+1]})
			i = j + 1
		case c == '"' || c == '`':
			j := i + 1
			for j < n && sql[j] != c {
				j++
			}
			if j >= n {
				return out
			}
			out = append(out, token{kind: tIdent, text: strings.ToLower(sql[i+1 : j]), quoted: true})
			i = j + 1
		case c == '?':
			seq++
			out = append(out, token{kind: tParam, text: "?", param: seq})
			i++
		case c == '$' && i+1 < n && isDigit(sql[i+1]):
			j := i + 1
			for j < n && isDigit(sql[j]) {
				j++
			}
			ord, _ := strconv.Atoi(sql[i+1 : j])
			out = append(out, token{kind: tParam, text: sql[i:j], param: ord})
			i = j
		case (c == ':' || c == '@') && i+1 < n && isIdentStart(sql[i+1]) && !(c == ':' && i > 0 && sql[i-1] == ':'):
			j := i + 1
			for j < n && isIdentPart(sql[j]) {
				j++
			}
			seq++
			out = append(out, token{kind: tParam, text: sql[i:j], param: seq})
			i = j
		case isDigit(c):
			j := i
			for j < n && (isDigit(sql[j]) || sql[j] == '.') {
				j++
			}
			out = append(out, token{kind: tNumber, text: sql[i:j]})
			i = j
		case isIdentStart(c):
			j := i
			for j < n && isIdentPart(sql[j]) {
				j++
			}
			out = append(out, token{kind: tIdent, text: strings.ToLower(sql[i:j])})
			i = j
		default:
			two := ""
			if i+1 < n {
				two = sql[i : i+2]
			}
			switch two {
			case "<=", ">=", "<>", "!=", "||", "::":
				out = append(out, token{kind: tPunct, text: two})
				i += 2
			default:
				out = append(out, token{kind: tPunct, text: string(c)})
				i++
			}
		}
	}
	return out
}

func isDigit(c byte) bool      { return c >= '0' && c <= '9' }
func isIdentStart(c byte) bool { return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z') || c >= 0x80 }
func isIdentPart(c byte) bool  { return isIdentStart(c) || isDigit(c) || c == '$' }

// Normalize renders a statement with every literal replaced by ?, identifiers
// lowercased and whitespace collapsed. A report quotes this form only, so a literal
// inlined into a statement never reaches it.
func Normalize(sql string) string {
	var b strings.Builder
	for i, t := range tokenize(sql) {
		if i > 0 {
			b.WriteByte(' ')
		}
		switch t.kind {
		case tString, tNumber:
			b.WriteByte('?')
		default:
			b.WriteString(t.text)
		}
	}
	return b.String()
}
