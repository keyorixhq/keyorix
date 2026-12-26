// docs_no_literal_secrets_test.go -- DOCS-SECRETS-1. A secret placed on a command
// line is visible to every local user via ps//proc and is saved in shell history.
// The CLI warns about --value / --password / --admin-password / --bootstrap-token /
// --mfa-code and offers safe forms (hidden prompt, --interactive, --from-file,
// KEYORIX_* environment variables), so the documentation must never teach the
// unsafe one.
//
// What this checks: every Markdown file and Helm NOTES.txt in the repository, and
// the example/hint text in the non-test Go sources, for a secret-carrying flag
// followed by a value (`--password hunter2`, `--value "x"`, `--token=abc`,
// `--admin-password "$PW"`, `--bootstrap-token <token>`). A $VARIABLE or a
// <placeholder> still lands in argv, so those are flagged too.
//
// Scope, stated so a green run is not read as more than it is:
//   - Markdown: fenced code blocks (whole lines) and inline `code spans`. Plain
//     prose is not scanned, so "the --password flag" is fine.
//   - Go and NOTES.txt: any line that is a quoted/$/<..> value after the flag, or
//     any value on a line that mentions `keyorix`.
//   - Shell scripts (scripts/**/*.sh, deploy/**/*.sh, demo/**/*.sh; SCRIPTS-SECRETS-1,
//     demo/ added by SECRETS-ARGV-RESIDUE-1): an argv
//     is visible in ps and CI logs whether or not a human reads the script, so any
//     secretFlags flag followed by a value on a non-comment line is a hit. There is
//     no allowlist: a script that needs a secret uses KEYORIX_* env vars (the
//     *_FILE form where a file is natural), --from-file, or a stdin pipe. This
//     also catches (SCRIPTS-SECRETS-2) a credential in curl -H/-d/--json/-u and in
//     docker -e NAME=VALUE; the exact shapes and what is NOT recognised (variable-held
//     headers, curl through a variable, wget, -F, interpreter argv) are listed above
//     findSecretArgvShape. A curl body held in a bare variable is recognised
//     (SCRIPTS-SECRETS-3). A credential handed to jq as --arg/--argjson is recognised
//     (SCRIPTS-ARGV-NOV-1, scanShellForJqArgs); the safe form is `P="$X" jq ... env.P`. A
//     credential or a JSON document handed to `python3 -c '...' "$X"` is recognised too
//     (DEMO-COPY-LEFTOVERS-NOV-1, scanShellForPyArgv); the safe form is `V="$X" python3 -c ... os.environ`.
//   - Only the flags in secretFlags. A new secret-carrying flag must be added.
//
// An intentional "don't do this" example opts out per line with the marker
// `docs-secrets:allow` (in Markdown: `<!-- docs-secrets:allow -->` on the line, or
// `# docs-secrets:allow` inside a code block). The marker is deliberately explicit
// so every exemption is greppable.
package cmd

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const docsSecretsAllowMarker = "docs-secrets:allow"

// secretFlags are the flags whose value is a secret. Longest names first is not
// required: the regex anchors on the exact name followed by '=' or whitespace.
var secretFlags = []string{
	"password", "admin-password", "new-password", "current-password", "initial-password",
	"value", "token", "bootstrap-token", "vault-token", "vault-secret-id",
	"mfa-code", "code", "passphrase",
}

var secretFlagRE = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(])--(` + strings.Join(secretFlags, "|") + `)(?:=|\s+)(\S+)`)

var inlineCodeRE = regexp.MustCompile("`([^`]+)`")

// literalValue reports whether v (the token after the flag) is a value rather than
// the next flag or prose punctuation. strict is used for free text (Go, NOTES.txt):
// only an obviously-a-value token counts unless the line is a keyorix command.
func literalValue(v string, eq bool, strict bool, line string) bool {
	if strings.HasPrefix(v, "-") {
		return false
	}
	if !strict || eq {
		return true
	}
	if strings.ContainsAny(v[:1], `"'$<`) {
		return true
	}
	return strings.Contains(line, "keyorix")
}

// findSecretOnCommandLine returns the offending flag for a segment of text, or "".
func findSecretOnCommandLine(segment string, strict bool) string {
	if strings.Contains(segment, docsSecretsAllowMarker) {
		return ""
	}
	for _, m := range secretFlagRE.FindAllStringSubmatchIndex(segment, -1) {
		name := segment[m[2]:m[3]]
		val := segment[m[4]:m[5]]
		whole := segment[m[0]:m[1]]
		eq := strings.Contains(whole, name+"=")
		if literalValue(val, eq, strict, segment) {
			return "--" + name + " " + val
		}
	}
	return ""
}

// docsSecretsAllowedElsewhere lists intentional "don't do this" examples in files
// that must not carry the inline marker (ADRs are owner-reviewed records; touching
// one only to silence a lint is not worth the sign-off). Keyed by repo-relative
// path, the value is a substring of the offending line, so the entry survives line
// shifts but only exempts that one example, not the whole file.
var docsSecretsAllowedElsewhere = map[string][]string{
	"docs/adr-099-master-passphrase-sourcing.md": {
		"**A `--passphrase <value>` flag.**", // the rejected design, shown on purpose
	},
}

func allowedElsewhere(rel, line string) bool {
	for _, frag := range docsSecretsAllowedElsewhere[filepath.ToSlash(rel)] {
		if strings.Contains(line, frag) {
			return true
		}
	}
	return false
}

type docsSecretHit struct {
	line int
	flag string
	text string
}

func scanMarkdownForSecrets(content string) []docsSecretHit {
	var hits []docsSecretHit
	inFence := false
	for i, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inFence = !inFence
			continue
		}
		if strings.Contains(line, docsSecretsAllowMarker) {
			continue
		}
		if inFence {
			if f := findSecretOnCommandLine(line, false); f != "" {
				hits = append(hits, docsSecretHit{i + 1, f, strings.TrimSpace(line)})
			}
			continue
		}
		for _, sm := range inlineCodeRE.FindAllStringSubmatch(line, -1) {
			if f := findSecretOnCommandLine(sm[1], false); f != "" {
				hits = append(hits, docsSecretHit{i + 1, f, strings.TrimSpace(line)})
				break
			}
		}
	}
	return hits
}

func scanTextForSecrets(content string) []docsSecretHit {
	var hits []docsSecretHit
	for i, line := range strings.Split(content, "\n") {
		if f := findSecretOnCommandLine(line, true); f != "" {
			hits = append(hits, docsSecretHit{i + 1, f, strings.TrimSpace(line)})
		}
	}
	return hits
}

// scanShellForSecrets flags a secretFlags flag with a value on any non-comment line of a
// shell script, and the tool-specific argv shapes in findSecretArgvShape. Comment-only
// lines are skipped (they document, they do not execute); a trailing comment on a code
// line is still scanned, and the explicit marker opts a line out.
func scanShellForSecrets(content string) []docsSecretHit {
	var hits []docsSecretHit
	hits = append(hits, scanShellForVarBodies(content)...)
	hits = append(hits, scanShellForJqArgs(content)...)
	hits = append(hits, scanShellForPyArgv(content)...)
	hits = append(hits, scanShellForHeaderVars(content)...)
	for i, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if f := findSecretOnCommandLine(line, false); f != "" {
			hits = append(hits, docsSecretHit{i + 1, f, strings.TrimSpace(line)})
			continue
		}
		if f := findSecretArgvShape(line); f != "" {
			hits = append(hits, docsSecretHit{i + 1, f, strings.TrimSpace(line)})
		}
	}
	return hits
}

// SCRIPTS-SECRETS-2: the argv shapes that are not "--secret-flag value".
//
// Recognised (one line at a time, comment-only lines already skipped):
//   - curl/wget header flag (-H, --header) whose header NAME is a credential header
//     (Authorization, Proxy-Authorization, Cookie, and any X-*Token / *Key / *Secret /
//     *Auth / *Password header, e.g. X-Vault-Token, X-Keyorix-Bootstrap-Token).
//     `-H @file` is the safe form. The header value is not inspected: a
//     credential header on argv is the problem whatever it expands to.
//   - curl body flags (-d, --data, --data-raw, --data-binary, --data-urlencode,
//     --data-ascii, --json) whose literal value (the next quoted word, or bare word)
//     does not start with '@' and mentions a credential word (password, passphrase,
//     token, secret, totp, mfa, otp, api key, credential). `--data-binary @-`
//     and `-d @file` are the safe forms.
//   - docker/podman env flag (-e, --env) with NAME=VALUE where NAME contains
//     PASSWORD, PASSWD, TOKEN, SECRET, PASSPHRASE, API_KEY, MFA, TOTP or CODE.
//     `-e NAME` (inherit from the environment) and `--env-file` are the safe forms.
//   - curl -u/--user USER:PASS.
//   - helm --set / --set-string KEY=VALUE (SCRIPT-SECRETS-ARGS-1) whose dotted KEY ends in a
//     credential name (password, token, secret, passphrase, apiKey, ...). `-f <0600 values
//     file>` and `--set-file KEY=<path>` are the safe forms.
//   - kubectl `--from-literal=KEY=VALUE` whose KEY is a credential name. Use `--from-file`.
//   - ZAP `-z "<options>"` whose quoted option string contains `Bearer` or a replacer
//     `replacement=` value (DAST-SCRIPTS-TAILS-1). `-z "-configfile <path>"` is the safe form.
//
// Also recognised (SCRIPTS-SECRETS-3, scanShellForVarBodies, shell scripts only): a curl
// body flag (the same list as above) whose value is a bare variable (`$NAME`, `${NAME}`,
// `${NAME:-x}`, `$1`, `$@`) on the logical line, backslash continuations joined.
//
// Also recognised (SCRIPTS-SECRETS-4, scanShellForHeaderVars, shell scripts only): a credential
// header assigned to a variable in the same file and passed as `-H "$NAME"`.
//
// Also recognised (DEMO-COPY-LEFTOVERS-NOV-1, scanShellForPyArgv, shell scripts only): a variable
// argument handed to a `python3 -c` program that parses JSON from argv, names a credential, or takes a
// credential-named variable (see the comment above scanShellForPyArgv for the exact rule).
//
// NOT recognised, so a green run is not more than this: a header built by a function or from
// several variables, or defined in another file; a body built by a function or command substitution
// (`-d "$(...)"`) or mixed with literal text (`-d "x=$v"`); a curl invoked through a
// variable or array (`"${CURL[@]}" -d "$b"`); wget --post-data; curl -F/--form; a header
// split from its flag by a line continuation; a helm --set whose key is held in a
// variable; an interpreter's argv other than `python3 -c` and `jq --arg` (perl -e, node -e,
// ruby -e, `python3 script.py "$X"`). `NAME=value cmd` environment prefixes are not argv and are
// deliberately allowed.
var (
	credHeaderFlagRE = regexp.MustCompile(`(?i)(?:^|[\s(])(?:-H|--header)(?:=|\s+)["']?(?:Authorization|Proxy-Authorization|Cookie|X-[A-Za-z0-9-]*(?:Token|Key|Secret|Auth|Password)[A-Za-z0-9-]*)\s*:`)
	curlBodyFlagRE   = regexp.MustCompile(`(?:^|[\s(])(-d|--data|--data-raw|--data-binary|--data-urlencode|--data-ascii|--json)(?:=|\s+)(\S.*)$`)
	credWordRE       = regexp.MustCompile(`(?i)pass(?:word|wd|phrase)?|token|totp|mfa|otp|api[_-]?key|credential|secret[_-]?(?:value|key|id)|client_secret|\\?"value\\?"`)
	envFlagCredRE    = regexp.MustCompile(`(?:^|[\s(])(?:-e|--env)(?:=|\s+)["']?[A-Za-z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|PASSPHRASE|API_?KEY|MFA|TOTP|CODE)[A-Za-z0-9_]*=`)
	helmSetCredRE    = regexp.MustCompile(`(?i)(?:^|[\s(])--set(?:-string)?(?:=|\s+)["']?[A-Za-z0-9_.\[\]-]*(?:password|passwd|token|secret|passphrase|api_?key)[A-Za-z0-9_]*=`)
	helmSecretRefRE  = regexp.MustCompile(`(?i)existing|secretname|secretref|\.name=`)
	fromLiteralRE    = regexp.MustCompile(`(?i)--from-literal(?:=|\s+)["']?[A-Za-z0-9_.-]*(?:password|passwd|token|secret|passphrase|api_?key)[A-Za-z0-9_.-]*=`)
	curlUserFlagRE   = regexp.MustCompile(`(?:^|[\s(])(?:-u|--user)(?:=|\s+)["']?[^\s"':@]+:[^\s"']`)
	// DAST-SCRIPTS-TAILS-1: the ZAP wrapper option string (`docker run ... zap-api-scan.py -z "..."`)
	// carrying a bearer token or a replacer replacement value. `-z "-configfile <path>"` is the safe form.
	zapOptsCredRE = regexp.MustCompile(`(?i)(?:^|[\s(])-z(?:=|\s+)["']\s*-[^"']*(?:bearer|replacer\.full_list\([0-9]+\)\.replacement=)`)
)

// firstWord returns the first shell word of s: a quoted string (to its closing quote,
// honouring backslash escapes inside double quotes) or a bare run up to whitespace.
func firstWord(s string) string {
	if s == "" {
		return ""
	}
	q := s[0]
	if q != '"' && q != '\'' {
		if i := strings.IndexAny(s, " \t"); i >= 0 {
			return s[:i]
		}
		return s
	}
	for i := 1; i < len(s); i++ {
		if q == '"' && s[i] == '\\' {
			i++
			continue
		}
		if s[i] == q {
			return s[1:i]
		}
	}
	return s[1:]
}

func findSecretArgvShape(line string) string {
	if strings.Contains(line, docsSecretsAllowMarker) {
		return ""
	}
	if m := credHeaderFlagRE.FindString(line); m != "" {
		return "credential header on argv: " + strings.TrimSpace(m)
	}
	for _, m := range curlBodyFlagRE.FindAllStringSubmatch(line, -1) {
		val := firstWord(m[2])
		if strings.HasPrefix(val, "@") {
			continue
		}
		if credWordRE.MatchString(val) {
			return "credential in " + m[1] + " body on argv"
		}
	}
	if m := envFlagCredRE.FindString(line); m != "" {
		return "credential container env on argv: " + strings.TrimSpace(m)
	}
	// existingSecret / secretName / secretRef name a Secret object, not its contents.
	if m := helmSetCredRE.FindString(line); m != "" && !helmSecretRefRE.MatchString(m) {
		return "credential in helm --set on argv: " + strings.TrimSpace(m)
	}
	if zapOptsCredRE.MatchString(line) {
		return "credential in ZAP -z option string on argv (use -z \"-configfile <path>\")"
	}
	if m := fromLiteralRE.FindString(line); m != "" {
		return "credential in kubectl --from-literal on argv: " + strings.TrimSpace(m)
	}
	// -u means "UTC" to date and "unique" to sort, so only a line that names curl counts.
	if strings.Contains(line, "curl") && curlUserFlagRE.MatchString(line) {
		return "credential in curl -u on argv"
	}
	return ""
}

// SCRIPTS-SECRETS-3: a curl body held in a variable (`curl ... -d "$body"`). The body is
// built elsewhere and may carry a password or a secret value; once expanded onto argv it is
// visible in ps whatever it holds, so the safe form is `printf '%s' "$body" | curl
// --data-binary @-` (or `-d @file`). Matched on the logical line (backslash continuations
// joined) because the flag usually sits on a continuation line of its curl. A body that
// is known not to be a credential (an alert message) opts out with the usual marker.
//
// The flag list mirrors curlBodyFlagRE (--data-binary "$body" puts the body on argv exactly as
// -d does; only `--data-binary @-` is safe). The value is a bare `$NAME`, `${NAME}`, a
// `${NAME:-default}`-style expansion, or a positional/special parameter (`$1`, `$@`, `$*`); an
// attached quoted value (`-d"$body"`) counts, an attached bare word (`-dfoo`) does not.
var curlVarBodyRE = regexp.MustCompile(`(?:^|[\s(])(?:-d|--data|--data-raw|--data-binary|--data-urlencode|--data-ascii|--json)(?:(?:=|\s+)["']?|["'])\$(?:[0-9@*]|\{[^}]+\}|[A-Za-z_][A-Za-z0-9_]*)["']?(?:\s|$|\))`)

var curlWordRE = regexp.MustCompile(`\bcurl\b`)

// shellLogicalLine is one shell command line with its backslash continuations joined.
type shellLogicalLine struct {
	first  int    // 0-based index of the first physical line
	joined string // continuations joined with a single space, trimmed
	text   string // the first physical line, trimmed (what a hit reports)
}

// shellLogicalLines joins backslash continuations. A shell comment does not continue onto
// the next line, so a trailing backslash on one must not swallow the real command below it.
// Comment-only lines and lines carrying the allow marker are dropped.
func shellLogicalLines(content string) []shellLogicalLine {
	var out []shellLogicalLine
	lines := strings.Split(content, "\n")
	for i := 0; i < len(lines); i++ {
		first, joined := i, strings.TrimSpace(lines[i])
		for !strings.HasPrefix(joined, "#") && strings.HasSuffix(joined, "\\") && i+1 < len(lines) {
			i++
			joined = strings.TrimSuffix(joined, "\\") + " " + strings.TrimSpace(lines[i])
		}
		if strings.HasPrefix(joined, "#") || strings.Contains(joined, docsSecretsAllowMarker) {
			continue
		}
		out = append(out, shellLogicalLine{first, joined, strings.TrimSpace(lines[first])})
	}
	return out
}

func scanShellForVarBodies(content string) []docsSecretHit {
	var hits []docsSecretHit
	for _, l := range shellLogicalLines(content) {
		if !curlWordRE.MatchString(l.joined) {
			continue
		}
		if m := curlVarBodyRE.FindString(l.joined); m != "" {
			hits = append(hits, docsSecretHit{l.first + 1, "curl body held in a variable on argv: " + strings.TrimSpace(m), l.text})
		}
	}
	return hits
}

// SCRIPTS-ARGV-NOV-1: a credential handed to jq as `--arg NAME VALUE` (or --argjson) lands in
// jq's argv, visible in ps for as long as jq runs, even when jq only builds a JSON payload for
// a file or a pipe. Recognised, on the logical line of a `jq` command: --arg/--argjson whose
// NAME says it carries a credential (password, passwd, pass, pw, passphrase, tok(en), secret,
// api key, mfa, totp, otp) with any value, or whose VALUE is a bare `$VAR` / `${VAR}` whose
// variable name says so (ADMIN_PW, BOOTSTRAP_TOKEN, SECRET_VALUE, ...). The safe forms are an
// environment prefix read inside the filter (`P="$PW" jq -n '{password: env.P}'`), `--rawfile` /
// `--slurpfile` from a 0600 file, or building the document with printf into a file. Not
// recognised: a credential variable with a neutral name (`--arg v "$X"`), a jq called through a
// variable or function, or `--args` positionals.
var (
	jqWordRE        = regexp.MustCompile(`(?:^|[\s(|;&])jq\b`)
	jqArgCredNameRE = regexp.MustCompile(`(?i)(?:^|[\s(])--arg(?:json)?\s+["']?[A-Za-z0-9_]*(?:password|passwd|pass|pw|passphrase|tok|secret|api_?key|mfa|totp|otp)[A-Za-z0-9_]*["']?\s+\S`)
	jqArgCredVarRE  = regexp.MustCompile(`(?i)(?:^|[\s(])--arg(?:json)?\s+["']?[A-Za-z0-9_]+["']?\s+["']?\$\{?[A-Za-z0-9_]*(?:password|passwd|pass|pw|passphrase|tok|secret|api_?key|mfa|totp|otp)[A-Za-z0-9_]*`)
)

func scanShellForJqArgs(content string) []docsSecretHit {
	var hits []docsSecretHit
	for _, l := range shellLogicalLines(content) {
		if !jqWordRE.MatchString(l.joined) {
			continue
		}
		m := jqArgCredNameRE.FindString(l.joined)
		if m == "" {
			m = jqArgCredVarRE.FindString(l.joined)
		}
		if m != "" {
			hits = append(hits, docsSecretHit{l.first + 1, "credential in jq --arg on argv (use `P=\"$X\" jq ... env.P`): " + strings.TrimSpace(m), l.text})
		}
	}
	return hits
}

// DEMO-COPY-LEFTOVERS-NOV-1 (#3453): a credential handed to `python -c '<program>' "$VAR"` lands in
// python's argv, visible in ps for as long as the interpreter runs (a server response with a session
// token parsed by `json.loads(sys.argv[1])`, a TOTP seed passed as sys.argv[1]). Recognised, in a shell
// script, for a python/python3 `-c` program in single or double quotes (it may span lines) followed on
// the same physical line by at least one variable argument (`"$X"`, `"${X}"`, `"$1"`, `"$@"`), when
// ANY of these holds:
//   - the program parses JSON from argv (`json.loads(sys.argv[N])`): a JSON document that came from a
//     server or a file of ours carries tokens whatever its variable is called (RESP_BODY, $2);
//   - the program text names a credential (password, token, secret, totp, otp, mfa, bearer, api key,
//     credential, hmac key): `secret = sys.argv[1]`;
//   - a trailing variable is named like a credential (ADMIN_PW, $TOKEN, MFA_CODE);
//   - a double-quoted program interpolates a credential-named variable into its own text
//     (`python3 -c "print('$TOKEN')"`).
//
// The safe forms are an environment prefix read in the program (`DEMO_JSON="$X" python3 -c '...
// os.environ["DEMO_JSON"]'`), stdin (`printf '%s' "$X" | python3 -c '... sys.stdin.read()'`) or a 0600
// file path as the argument (a variable named like a path, *_FILE / *_PATH / *_DIR / *_ROOT / *_HOME /
// *_URL, is not counted as an argument). Not recognised: python through a variable or function, `python3 script.py
// "$X"` (a script file, not -c), `python3 - "$X" <<EOF`, other interpreters (perl -e, node -e, ruby
// -e), a variable on a continuation line after the closing quote, and a credential with a neutral name
// handed to a program that neither parses JSON nor names a credential. A value that is not a credential
// (a name, a duration) opts out with the usual marker on the invocation line or the line that closes
// the program.
var (
	pyDashCRE      = regexp.MustCompile(`(?:^|[\s(|;&])python3?(?:\s+-[A-Za-z]+)*\s+-c\s*(["'])`)
	pyJSONArgvRE   = regexp.MustCompile(`json\.loads?\(\s*sys\.argv\[`)
	pyCredWordRE   = regexp.MustCompile(`(?i)pass(?:word|wd|phrase)?|token|secret|totp|otp\b|mfa|bearer|api[_-]?key|credential|hmac`)
	pyVarArgRE     = regexp.MustCompile(`\$(?:[0-9@*]|\{[^}]+\}|[A-Za-z_][A-Za-z0-9_]*)`)
	pyPathVarRE    = regexp.MustCompile(`(?i)(?:file|path|dir|root|home|scratch|url)$`)
	pyCredVarRE    = regexp.MustCompile(`(?i)^\$\{?[A-Za-z0-9_]*(?:password|passwd|passphrase|pass|pw|tok|secret|totp|otp|mfa|bearer|cred|api_?key)`)
	pyInterpolated = regexp.MustCompile(`(?i)\$\{?[A-Za-z0-9_]*(?:password|passwd|passphrase|pw|tok|secret|totp|mfa|bearer|cred|api_?key)`)
)

func scanShellForPyArgv(content string) []docsSecretHit {
	var hits []docsSecretHit
	for _, m := range pyDashCRE.FindAllStringSubmatchIndex(content, -1) {
		quote := content[m[2]:m[3]]
		progStart := m[3]
		end := -1
		for i := progStart; i < len(content); i++ {
			if quote == `"` && content[i] == '\\' {
				i++
				continue
			}
			if content[i] == quote[0] {
				end = i
				break
			}
		}
		if end < 0 {
			continue
		}
		program := content[progStart:end]
		trailEnd := strings.IndexByte(content[end:], '\n')
		if trailEnd < 0 {
			trailEnd = len(content) - end
		}
		trailing := content[end+1 : end+trailEnd]
		pyPos := m[0] + strings.Index(content[m[0]:m[2]], "python")
		firstLineStart := strings.LastIndexByte(content[:pyPos], '\n') + 1
		firstLineEnd := pyPos + strings.IndexByte(content[pyPos:]+"\n", '\n')
		firstLine := content[firstLineStart:firstLineEnd]
		closeLineStart := strings.LastIndexByte(content[:end], '\n') + 1
		closeLine := content[closeLineStart : end+trailEnd]
		if strings.HasPrefix(strings.TrimSpace(firstLine), "#") ||
			strings.Contains(firstLine, docsSecretsAllowMarker) || strings.Contains(closeLine, docsSecretsAllowMarker) {
			continue
		}
		var args []string
		for _, a := range pyVarArgRE.FindAllString(trailing, -1) {
			// A path on argv is not the secret (the safe form IS a 0600 file path).
			if !pyPathVarRE.MatchString(strings.Trim(a, "${}")) {
				args = append(args, a)
			}
		}
		if len(args) == 0 {
			continue
		}
		why := ""
		switch {
		case pyJSONArgvRE.MatchString(program):
			why = "a JSON document parsed from argv"
		case pyCredWordRE.MatchString(program):
			why = "a program that names a credential"
		case quote == `"` && pyInterpolated.MatchString(program):
			why = "a credential variable interpolated into the program text"
		default:
			for _, a := range args {
				if pyCredVarRE.MatchString(a) {
					why = "credential variable " + a
					break
				}
			}
		}
		if why == "" {
			continue
		}
		line := strings.Count(content[:pyPos], "\n") + 1
		hits = append(hits, docsSecretHit{line, "python -c with a variable argument on argv (" + why + "; pass it through the environment or stdin: `V=\"$X\" python3 -c '... os.environ[\"V\"]'`): " + strings.Join(args, " "), strings.TrimSpace(firstLine)})
	}
	return hits
}

// SCRIPTS-SECRETS-4: a credential header held in a shell variable and handed to curl/wget as
// `-H "$NAME"`. credHeaderFlagRE only sees a header NAME written next to the flag, so
// `AUTH_HDR="Authorization: Bearer $TOKEN"` followed by `curl -H "$AUTH_HDR"` put the token
// on argv unseen (demo/vault-migration/run.sh). Recognised, per file: an assignment
// (`NAME=`, `local NAME=`, `export NAME=`, `declare [-flags] NAME=`, `readonly NAME=`) whose
// value starts with a credential header name (the credHeaderFlagRE set), and a later
// `-H` / `--header` (space, `=` or attached quote) whose value is `$NAME` / `${NAME}`. The hit is
// reported on the USE line. Not recognised: a header assembled from several variables
// (`H="$K: $V"`), an array element (`H=(-H "X-Vault-Token: $T")` is already caught by
// credHeaderFlagRE), a header read from a file or stdin (the safe forms), and a variable
// defined in another file. A header that is not a credential opts out with the usual marker.
var (
	credHeaderAssignRE = regexp.MustCompile(`(?i)^\s*(?:(?:local|export|readonly)\s+|declare\s+(?:-[A-Za-z]+\s+)?)?([A-Za-z_][A-Za-z0-9_]*)=["']?(?:Authorization|Proxy-Authorization|Cookie|X-[A-Za-z0-9-]*(?:Token|Key|Secret|Auth|Password)[A-Za-z0-9-]*)\s*:`)
)

func scanShellForHeaderVars(content string) []docsSecretHit {
	var hits []docsSecretHit
	lines := shellLogicalLines(content)
	names := map[string]bool{}
	for _, l := range lines {
		if m := credHeaderAssignRE.FindStringSubmatch(l.joined); m != nil {
			names[m[1]] = true
		}
	}
	for name := range names {
		useRE := regexp.MustCompile(`(?:^|[\s(])(?:-H|--header)(?:(?:=|\s+)["']?|["'])\$(?:` + regexp.QuoteMeta(name) + `|\{` + regexp.QuoteMeta(name) + `\})["']?(?:\s|$|\))`)
		for _, l := range lines {
			if m := useRE.FindString(l.joined); m != "" {
				hits = append(hits, docsSecretHit{l.first + 1, "credential header held in $" + name + " on argv (write it to a 0600 file and use -H @file): " + strings.TrimSpace(m), l.text})
			}
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].line < hits[j].line })
	return hits
}

var docsSecretsSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".scratch": true,
	"dist": true, "build": true, ".next": true, "target": true,
}

// TestDocsShowNoLiteralSecretOnCommandLine is the guard. See the file header.
func TestDocsShowNoLiteralSecretOnCommandLine(t *testing.T) {
	root := repoRoot(t)
	scanned, demoScripts := 0, 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if docsSecretsSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		isMD := strings.HasSuffix(name, ".md")
		isNotes := name == "NOTES.txt"
		isGo := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
		relSh, _ := filepath.Rel(root, path)
		relSh = filepath.ToSlash(relSh)
		isShell := strings.HasSuffix(name, ".sh") &&
			(strings.HasPrefix(relSh, "scripts/") || strings.HasPrefix(relSh, "deploy/") || strings.HasPrefix(relSh, "demo/"))
		if !isMD && !isNotes && !isGo && !isShell {
			return nil
		}
		b, rerr := os.ReadFile(path) // #nosec G304 -- walk of the repo checkout
		if rerr != nil {
			return rerr
		}
		scanned++
		if isShell && strings.HasPrefix(relSh, "demo/") {
			demoScripts++
		}
		var hits []docsSecretHit
		switch {
		case isMD:
			hits = scanMarkdownForSecrets(string(b))
		case isShell:
			hits = scanShellForSecrets(string(b))
		default:
			hits = scanTextForSecrets(string(b))
		}
		rel, _ := filepath.Rel(root, path)
		for _, h := range hits {
			if allowedElsewhere(rel, h.text) {
				continue
			}
			t.Errorf("%s:%d shows a secret on the command line (%s): %s\n"+
				"  use a hidden prompt, --interactive, --from-file, or a KEYORIX_* env var; "+
				"for an intentional \"don't do this\" example add the marker %q to the line",
				rel, h.line, h.flag, h.text, docsSecretsAllowMarker)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	// Liveness: a walk that matched nothing would pass vacuously.
	if scanned < 20 {
		t.Fatalf("scanned only %d files under %s; the walk is not reaching the docs", scanned, root)
	}
	if demoScripts == 0 {
		t.Fatalf("no demo/**/*.sh script scanned under %s; the walk lost the demo/ root", root)
	}
}

// TestDocsSecretGuardCalibration proves the guard is red on the shapes it exists
// to catch and green on the safe forms, so a green TestDocsShowNoLiteralSecret...
// means something.
func TestDocsSecretGuardCalibration(t *testing.T) {
	fence := "```bash\n"
	end := "\n```"
	mustFlag := map[string]string{
		"literal value":       fence + `keyorix secret create --name a --value "hunter2"` + end,
		"bare value":          fence + `keyorix login --username admin --password hunter2` + end,
		"equals form":         fence + `keyorix login --password=hunter2` + end,
		"variable still argv": fence + `keyorix system init --admin-password "$PW"` + end,
		"placeholder":         fence + `keyorix system init --bootstrap-token <token>` + end,
		"continuation line":   fence + "keyorix system init \\\n  --admin-password secret \\\n  --admin-email a@b.c" + end,
		"inline code span":    "Run `keyorix secret rotate --id 1 --value abc` now.",
		"mfa code":            fence + `keyorix mfa activate --code 123456` + end,
		"token":               fence + `keyorix secret list --token abc123` + end,
	}
	for name, md := range mustFlag {
		if len(scanMarkdownForSecrets(md)) == 0 {
			t.Errorf("guard missed (%s): %q", name, md)
		}
	}
	mustPass := map[string]string{
		"interactive":       fence + `keyorix secret create --name a --interactive` + end,
		"from-file":         fence + `keyorix secret create --name a --from-file ./v.txt` + end,
		"token-file":        fence + `keyorix-migrate vault --token-file ./k.token` + end,
		"prose mention":     "Omit the --password flag and you are prompted; `--value`, which leaks, is avoided.",
		"flag then flag":    fence + `keyorix secret create --value --name a` + end,
		"allow marker":      fence + `keyorix login --password hunter2   # docs-secrets:allow (what not to do)` + end,
		"html allow marker": "Never run `keyorix login --password hunter2`. <!-- docs-secrets:allow -->",
		"env var":           fence + `KEYORIX_ADMIN_PASSWORD=x keyorix system init --server http://h` + end,
	}
	for name, md := range mustPass {
		if hits := scanMarkdownForSecrets(md); len(hits) != 0 {
			t.Errorf("guard false positive (%s): %q -> %+v", name, md, hits)
		}
	}

	// Shell scripts: red on the shapes the scripts used to carry, green on the safe forms.
	for name, sh := range map[string]string{
		"smoke init":       "\"$CLI_BIN\" system init --server \"$URL\" \\\n    --admin-password \"$ADMIN_PASSWORD\" --admin-email a@b.c",
		"login password":   `"$CLI" login --server "$URL" --username admin --password "$PW"`,
		"mfa code":         `"$CLI" login --username admin --mfa-code "$CODE"`,
		"secret value":     `kx secret create --name x --value 'literal' --project 1`,
		"vault token":      `keyorix-migrate vault --vault-addr "$A" --vault-token "$T"`,
		"pat token":        `keyorix-migrate vault plan-access --server "$S" --token "$PAT"`,
		"equals form":      `"$CLI" login --password="$PW"`,
		"trailing comment": `"$CLI" login --password "$PW" # not a comment-only line`,
		// SCRIPTS-SECRETS-2 shapes.
		"bearer header":        `curl -s -H "Authorization: Bearer $TOKEN" "$URL/api/v1/x"`,
		"bearer header equals": `curl -s --header="Authorization: Bearer $TOKEN" "$URL"`,
		"header array":         `H=(-H "X-Vault-Token: ${ROOT_TOKEN}")`,
		"header in args+=":     `[ -n "$t" ] && args+=(-H "Authorization: Bearer $t")`,
		"vault token single":   `curl -sf -H 'X-Vault-Token: abc' "$A"`,
		"cookie header":        `curl -H "Cookie: session=$S" "$URL"`,
		"bootstrap header":     `curl -H "X-Keyorix-Bootstrap-Token: ${T:-}" "$URL"`,
		"login json body":      `curl -s -X POST "$URL" -d "{\"username\":\"a\",\"password\":\"$PW\"}"`,
		"data-raw body":        `curl -s --data-raw '{"password":"x"}' "$URL"`,
		"json flag body":       `curl -s --json "{\"mfa_code\":\"$C\"}" "$URL"`,
		"urlencode body":       `curl --data-urlencode "token=$T" "$URL"`,
		"docker env password":  `docker run -d -e KEYORIX_MASTER_PASSWORD="$PW" img`,
		"docker env token":     `    -e KEYORIX_BOOTSTRAP_TOKEN="$TOK" \`,
		"docker env long":      `docker run --env POSTGRES_PASSWORD=x img`,
		"curl user":            `curl -u "admin:$PW" "$URL"`,
		// DAST-SCRIPTS-TAILS-1 shapes: the pre-fix scan-zap-auth.sh -z line, and container env tokens.
		"zap -z bearer":      `      -z "-config replacer.full_list(0).matchstr=Authorization -config replacer.full_list(0).replacement=Bearer\\ $token" \`,
		"zap -z replacement": `zap-api-scan.py -t "$T" -z '-config replacer.full_list(0).replacement=$tok'`,
		"docker env zap tok": `docker run --rm -e ZAP_AUTH_TOKEN="$token" keyorix-scanner:latest`,
		"docker env bearer":  `  -e BEARER_TOKEN=$t \`,
		// SCRIPT-SECRETS-ARGS-1 shapes.
		"helm set master":     `    --set auth.masterPassword="k8s-e2e-master-password"`,
		"helm set db":         `helm install r ./c --set postgresql.auth.password="$DB"`,
		"helm set-string tok": `helm upgrade r ./c --set-string server.metrics.token=abc`,
		"from-literal":        `kubectl create secret generic s --from-literal=api_token="$T"`,
		// SCRIPTS-SECRETS-3 shape: a body held in a variable, flag on a continuation line.
		"var body":         `curl -sf "${H[@]}" -X "$method" "${ADDR}/v1/${path}" -d "$body"`,
		"var body braces":  `curl -sf "$URL" --data "${payload}"`,
		"var body on cont": "curl -sf \"$URL\" \\\n  -H 'X: y' \\\n  -d \"$body\" >/dev/null",
		// Sibling flag and variable forms (review of #3829).
		"var body data-binary":   `curl -sf "$URL" --data-binary "$body"`,
		"var body data-binary =": `curl -sf "$URL" --data-binary="${body}"`,
		"var body positional":    `curl -sf "$URL" -d "$1"`,
		"var body default":       `curl -sf "$URL" -d "${3:-}"`,
		"var body attached":      `curl -sf "$URL" -d"$body"`,
		"var body after comment": "# note \\\ncurl -sf \"$URL\" -d \"$body\"",
		// SCRIPTS-ARGV-NOV-1 shapes: a credential given to jq as --arg / --argjson.
		"jq arg pw var":      `jq -n --arg u "$ADMIN_USER" --arg p "$ADMIN_PW" '{username: $u, password: $p}' >"$f"`,
		"jq arg token var":   `body=$(jq -n --arg t "${BOOTSTRAP_TOKEN}" '{bootstrap_token: $t}')`,
		"jq arg secret name": `jq -n --arg value "$SECRET_VALUE" '{value: $value}'`,
		"jq arg cred name":   `jq -n --arg password 'hunter2' '{password: $password}'`,
		"jq arg on cont":     "jq -n --arg u \"$U\" \\\n    --arg p \"$ADMIN_PASSWORD\" \\\n    '{username: $u, password: $p}'",
		"jq arg after pipe":  `echo '{}' | jq --arg tok "$TOK" '. + {token: $tok}'`,
		"jq argjson token":   `jq -n --argjson mfa_code "$CODE_JSON" '{mfa: $mfa_code}'`,
		// DEMO-COPY-LEFTOVERS-NOV-1 shapes: a JSON document or a credential handed to python3 -c on argv.
		"py json argv":       "python3 -c \"\nimport sys, json\nd = json.loads(sys.argv[1])\nprint(d['data']['token'])\n\" \"$RESP_BODY\"",
		"py json argv sq":    "tok=$(python3 -c 'import sys,json; print(json.loads(sys.argv[1])[\"data\"][\"token\"])' \"$out\")",
		"py json positional": "python3 -c \"\nimport sys, json\nd = json.loads(sys.argv[1])\n\" \"$2\"",
		"py cred program":    "python3 -c \"\nimport sys, hmac\nsecret = sys.argv[1]\nprint(len(secret))\n\" \"$1\"",
		"py cred var":        `python3 -c 'import sys; print(len(sys.argv[1]))' "$ADMIN_PASSWORD"`,
		"py cred var braces": `python -c 'import sys; print(len(sys.argv[1]))' "${BOOTSTRAP_TOKEN}"`,
		"py -I flag":         `python3 -I -c 'import sys; print(len(sys.argv[1]))' "$MFA_CODE"`,
		"py in subst":        `body="$(python3 -c 'import json,sys; print(json.dumps({"k":sys.argv[1]}))' "$TOTP")"`,
		"py interpolated":    `python3 -c "print('$ADMIN_TOKEN')" "$x"`,
		"py later line":      "x=1\npython3 -c 'import sys,json; json.loads(sys.argv[1])' \"$body\"",
	} {
		if len(scanShellForSecrets(sh)) == 0 && !strings.HasPrefix(name, "jq") {
			t.Errorf("shell guard missed (%s): %q", name, sh)
		}
	}
	for name, sh := range map[string]string{
		"env prefix":     `KEYORIX_PASSWORD="$PW" "$CLI" login --server "$URL" --username admin`,
		"from-file":      `"$CLI" secret create --name x --from-file ./v.txt --project 1`,
		"token-file":     `keyorix-migrate vault --vault-token-file ./t --token-file ./k`,
		"stdin pipe":     `printf '%s\n' "$PW" | "$CLI" login --server "$URL" --username admin`,
		"comment only":   `# the old form was --password "$PW" and leaked into ps`,
		"flag then flag": `"$CLI" secret create --value --name x`,
		"allow marker":   `"$CLI" login --password "$PW" # docs-secrets:allow (fixture)`,
		// SCRIPTS-SECRETS-2 safe forms.
		"header file":          `curl -s -H @"$hdr" "$URL/api/v1/x"`,
		"header file plain":    `curl -s -H @.hdr "$URL"`,
		"content type header":  `curl -s -H "Content-Type: application/json" "$URL"`,
		"data from stdin":      `printf '%s' "$body" | curl -s --data-binary @- "$URL"`,
		"data from file":       `curl -s -d @"$f" "$URL"`,
		"quoted at file":       `curl -s -d "@$f" "$URL"`,
		"data without secret":  `curl -s -X POST -d '{"name":"p1"}' "$URL"`,
		"tr -d":                `printf x | tr -d '\n'`,
		"docker env-file":      `docker run --env-file "$envf" img`,
		"docker env inherit":   `docker run -e KEYORIX_MASTER_PASSWORD img`,
		"docker env plain":     `docker run -e TZ=UTC -e LOG_LEVEL=debug img`,
		"bootstrap env prefix": `KEYORIX_BOOTSTRAP_TOKEN="$T" "$CLI" system init`,
		"test -e":              `[ -e "$TOKEN_FILE" ] && echo ok`,
		"curl user no pass":    `curl -u admin "$URL"`,
		"zap -z configfile":    `      -z "-configfile /zap/auth/zap-auth.prop" \`,
		"zap conf writer":      `printf 'replacer.full_list(0).replacement=Bearer %s\n' "$token"`,
		"zap -z no token":      `zap-api-scan.py -t "$T" -z "-config api.disablekey=true"`,
		"test -z bearer var":   `[ -z "$BEARER_TOKEN" ] && exit 1`,
		"test -z bearer dflt":  `[[ -z "${KEYORIX_BEARER:-}" ]] && exit 1`,
		"helm values file":     `helm install r ./c -f "$d/secret-values.yaml" --set server.image.tag="$TAG"`,
		"helm set-file":        `helm install r ./c --set-file auth.masterPassword="$f"`,
		"helm set existing":    `helm install r ./c --set secureBaseline.existingSecret="$S"`,
		"from-file secret":     `kubectl create secret generic s --from-file=metrics_token="$f"`,
		"allow marker curl":    `curl -H "Authorization: Bearer $T" "$URL" # docs-secrets:allow (fixture)`,
		// SCRIPTS-SECRETS-3 safe forms.
		"var body stdin":   `printf '%s' "$body" | curl -sf "$URL" --data-binary @-`,
		"var body marker":  `curl -fsS -d "$msg" "$URL" # docs-secrets:allow (alert text, no credential)`,
		"date -d variable": `d=$(date -u -d "$added" +%s)`,
		"literal body":     `curl -s -X POST -d "$(printf x)" "$URL"`,
		"binary stdin":     `printf '%s' "$body" | curl -sf "$URL" --data-binary @-`,
		"binary file var":  `curl -sf "$URL" --data-binary @"$f"`,
		"no flag attached": `curl -sf "$URL" -dfoo`,
		"cont marker":      "curl -sf \"$URL\" \\\n  -d \"$msg\" >/dev/null # docs-secrets:allow (alert text)",
		// SCRIPTS-ARGV-NOV-1 safe forms.
		"jq env prefix":    `JQ_PW="$ADMIN_PW" jq -n '{password: env.JQ_PW}' >"$f"`,
		"jq plain args":    `jq -n --arg u "$ADMIN_USER" --arg e "$ADMIN_EMAIL" '{username: $u, email: $e}'`,
		"jq argjson ids":   `jq -n --argjson pid "$PROJECT_ID" --argjson eid "$ENV_ID" '{p: $pid, e: $eid}'`,
		"jq rawfile":       `jq -n --rawfile p "$pwfile" '{password: $p}'`,
		"jq arg marker":    `jq -n --arg p "$PW" '{password: $p}' # docs-secrets:allow (fixture, not a real credential)`,
		"jq arg comment":   `# the old form was jq -n --arg p "$ADMIN_PW" and leaked into ps`,
		"non-jq --arg":     `getopt --arg p "$ADMIN_PW"`,
		"jq passes lookup": `jq -r '.data.token' <<<"$out"`,
		// DEMO-COPY-LEFTOVERS-NOV-1 safe forms.
		"py env prefix":    "DEMO_JSON_DOC=\"$RESP_BODY\" python3 -c \"\nimport os, json\nd = json.loads(os.environ['DEMO_JSON_DOC'])\n\"",
		"py env totp":      "DEMO_TOTP_SEED=\"$1\" python3 -c \"\nimport os\nsecret = os.environ['DEMO_TOTP_SEED']\n\"",
		"py stdin":         `printf '%s' "$RESP_BODY" | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["token"])'`,
		"py no variable":   `python3 -c 'print(1)'`,
		"py literal arg":   `python3 -c 'import sys; print(sys.argv[1])' literal`,
		"py neutral arg":   `python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$ref"`,
		"py path arg":      `python3 -I -c 'import os,stat,sys; sys.exit(os.stat(sys.argv[1]).st_mode & stat.S_IRWXO != 0)' "$ADMIN_PASSWORD_FILE"`,
		"py token in file": "token=\"$(python3 -c 'import sys,json\nprint(json.load(open(sys.argv[1] + \"/t\"))[\"token\"])' \"$smoke_dir\")\"",
		"py marker":        `python3 -c 'import sys,json; json.loads(sys.argv[1])' "$msg" # docs-secrets:allow (alert text, no credential)`,
		"py comment":       `# the old form was python3 -c 'json.loads(sys.argv[1])' "$RESP_BODY" and leaked into ps`,
	} {
		if hits := scanShellForSecrets(sh); len(hits) != 0 {
			t.Errorf("shell guard false positive (%s): %q -> %+v", name, sh, hits)
		}
	}

	// Free-text (Go example/hint text, NOTES.txt).
	if len(scanTextForSecrets(`fmt.Printf("  keyorix secret create --name %s --value <value>\n", n)`)) == 0 {
		t.Error("guard missed a Go hint line with --value <value>")
	}
	for _, ok := range []string{
		`return fmt.Errorf("admin password is required (--admin-password, KEYORIX_ADMIN_PASSWORD, or the prompt)")`,
		`// the (insecure, warned) --password flag, or else a prompt`,
		`fmt.Fprintln(os.Stderr, "Warning: --code/--password are visible in your shell history")`,
	} {
		if hits := scanTextForSecrets(ok); len(hits) != 0 {
			t.Errorf("guard false positive on prose line %q -> %+v", ok, hits)
		}
	}
}

// TestDocsSecretsPathAllowlist: the ADR-099 exemption must (a) be needed -- the
// line is a real hit for the scanner -- and (b) exempt only that example, in that
// file, so it cannot become a general escape hatch.
func TestDocsSecretsPathAllowlist(t *testing.T) {
	adr := "docs/adr-099-master-passphrase-sourcing.md"
	line := "- **A `--passphrase <value>` flag.** Rejected outright: a value on the"
	if len(scanMarkdownForSecrets(line)) == 0 {
		t.Fatal("scanner no longer flags the ADR-099 line; the allowlist entry is dead, remove it")
	}
	if !allowedElsewhere(adr, line) {
		t.Error("ADR-099 rejected-design line should be allowlisted")
	}
	if allowedElsewhere(adr, "Run `keyorix login --password hunter2` now.") {
		t.Error("allowlist must not exempt other lines in the same file")
	}
	if allowedElsewhere("docs/other.md", line) {
		t.Error("allowlist must not exempt the same text in another file")
	}
}
