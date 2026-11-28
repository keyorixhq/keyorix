package healthscan

import (
	"regexp"
	"strings"
)

// PolicyPathBlock is one `path "..." { capabilities = [...] }` stanza extracted from a raw ACL
// policy's HCL text. Exported (ADR-114) so `vault plan-access` can consume the same parse this
// scan's own checks use, rather than re-implementing it.
type PolicyPathBlock struct {
	Path         string
	Capabilities []string
	// Constrained is set when the stanza carries allowed_parameters, denied_parameters,
	// required_parameters, min_wrapping_ttl or max_wrapping_ttl: it permits only some of the
	// requests its capabilities cover, which the capability list alone does not say.
	Constrained bool
}

// pathHeaderRE matches the opening of a Vault ACL policy's `path "<glob>" {` stanza. This is a
// deliberately tolerant, hand-rolled scanner — not a full HCL parser — matching this module's
// existing "small hand-rolled client, no SDK dependency" precedent (vaultsource's own doc
// comment) rather than adding an HCL parsing library for one narrow extraction task. It is
// proven against Vault's own documented example policies in policyparse_test.go — it is NOT a
// validator and does not need to be: a policy Vault itself rejected as malformed never reaches
// this scan. The stanza body runs to the matching closing brace (braces inside quoted strings do
// not count), so a nested map such as allowed_parameters = {...} no longer ends it early.
// Known limitations, stated rather than silently accepted: JSON-format policies (Vault accepts
// them) are not parsed and yield no blocks, and an unterminated stanza ends the scan.
var pathHeaderRE = regexp.MustCompile(`path\s+"([^"]+)"\s*\{`)
var capabilitiesRE = regexp.MustCompile(`capabilities\s*=\s*\[([^\]]*)\]`)
var capabilityItemRE = regexp.MustCompile(`"([^"]+)"`)
var constraintRE = regexp.MustCompile(`\b(allowed_parameters|denied_parameters|required_parameters|min_wrapping_ttl|max_wrapping_ttl)\b`)
var legacyPolicyRE = regexp.MustCompile(`\bpolicy\s*=\s*"(deny|sudo)"`)

func ParsePolicyHCL(raw string) []PolicyPathBlock {
	text := stripHCLComments(raw)
	var blocks []PolicyPathBlock
	for pos := 0; pos < len(text); {
		loc := pathHeaderRE.FindStringSubmatchIndex(text[pos:])
		if loc == nil {
			break
		}
		path := text[pos+loc[2] : pos+loc[3]]
		bodyStart := pos + loc[1]
		bodyEnd := matchingBrace(text, bodyStart)
		if bodyEnd < 0 {
			break // unterminated stanza: nothing after it can be told apart from its body.
		}
		body := text[bodyStart:bodyEnd]
		pos = bodyEnd + 1

		var caps []string
		if cm := capabilitiesRE.FindStringSubmatch(body); cm != nil {
			for _, cim := range capabilityItemRE.FindAllStringSubmatch(cm[1], -1) {
				caps = append(caps, cim[1])
			}
		} else if lm := legacyPolicyRE.FindStringSubmatch(body); lm != nil {
			// The deprecated `policy = "deny"` shorthand Vault still accepts. Only the two
			// values that restrict or bypass are mapped; "read"/"write" stay capability-less
			// (and so unmappable downstream) rather than guessing their expansion.
			caps = []string{lm[1]}
		}
		blocks = append(blocks, PolicyPathBlock{Path: path, Capabilities: caps, Constrained: constraintRE.MatchString(body)})
	}
	return blocks
}

// matchingBrace returns the index of the "}" closing a body that starts at from (just after its
// opening "{"), or -1. Braces inside double-quoted strings are skipped.
func matchingBrace(text string, from int) int {
	depth := 1
	inString := false
	for i := from; i < len(text); i++ {
		c := text[i]
		switch {
		case inString:
			if c == '\\' {
				i++
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// stripHCLComments blanks HCL's three comment forms (# and // to end of line, /* */) outside
// double-quoted strings, keeping newlines: a stanza inside a comment grants nothing in Vault.
func stripHCLComments(s string) string {
	var b strings.Builder
	inString := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inString:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
			b.WriteByte(c)
		case c == '#' || (c == '/' && i+1 < len(s) && s[i+1] == '/'):
			for i < len(s) && s[i] != '\n' {
				i++
			}
			b.WriteByte('\n')
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return b.String()
			}
			i += 2 + end + 1
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// isWildcardSudoGrant reports whether b grants "sudo" (which alone bypasses all other capability
// restrictions on the path) or both "create" and "update" (full write) on a path this scan
// treats as dangerously broad: exactly "*", or any path starting "sys/*" — the two glob shapes
// SESSION-G2 item (g) names explicitly.
func isWildcardSudoGrant(b PolicyPathBlock) bool {
	broad := b.Path == "*" || strings.HasPrefix(b.Path, "sys/*")
	if !broad {
		return false
	}
	hasSudo, hasCreate, hasUpdate := false, false, false
	for _, capability := range b.Capabilities {
		switch capability {
		case "sudo":
			hasSudo = true
		case "create":
			hasCreate = true
		case "update":
			hasUpdate = true
		}
	}
	return hasSudo || (hasCreate && hasUpdate)
}
