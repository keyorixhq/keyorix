package quote

import (
	"fmt"
	"strings"
)

// QuoteIdentifier renders s as a double-quoted PostgreSQL identifier (internal quotes
// doubled), so a crafted role name cannot break out into SQL. This is layer TWO of
// defense in depth: layer ONE is core.validateRotationRef
// (internal/core/rotation_executor.go), which already rejects quotes/backslashes/
// semicolons (plus path/query metacharacters and control characters) in the ref at
// configuration time, before it is ever persisted. Keep both — this quoting must not be
// removed just because the earlier layer also covers it; this function is the only
// defense against a role name reaching this backend through any future write path.
func QuoteIdentifier(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// QuoteLiteral renders s as a PostgreSQL escape-string constant, E'...', with internal
// backslashes and single quotes doubled. The E prefix makes backslash an escape
// character whatever standard_conforming_strings says, so the output decodes to s on
// every server. A plain '...' literal with only quotes doubled is safe only while
// standard_conforming_strings is on: with it off (a server, database or role setting)
// `\'` closes the string, and PostgresExecutor.Rotate sends this literal over the simple
// query protocol, which runs every ;-separated statement. The value can be
// caller-supplied (on-demand rotation), so this must not depend on server settings
// (TestQuoteLiteral_SafeWithStandardConformingStringsOff). See QuoteIdentifier's comment
// above: this is layer TWO of defense in depth alongside core.validateRotationRef.
func QuoteLiteral(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `''`)
	return `E'` + s + `'`
}

// QuoteMySQLString renders s as a single-quoted MySQL string literal with internal
// backslashes and single-quotes doubled — injection-safe under both the default and
// NO_BACKSLASH_ESCAPES sql_modes. This is layer TWO of defense in depth: layer ONE is
// core.validateRotationRef (internal/core/rotation_executor.go), which already rejects
// quotes/backslashes/semicolons (plus path/query metacharacters and control characters)
// in the ref at configuration time, before it is ever persisted. Keep both — this
// quoting must not be removed just because the earlier layer also covers it; this
// function is the only defense against a ref/host reaching this backend through any
// future write path.
func QuoteMySQLString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `''`)
	return "'" + s + "'"
}

// isAlnumByte reports whether b is an ASCII letter or digit, or any non-ASCII byte. Any
// other ASCII byte — '_', '-', '.', '/', ':', a quote, a space — counts as an explicit
// boundary between identifier segments for PrefixAllowed below. A non-ASCII byte is
// never a boundary: it is part of a multi-byte UTF-8 character, usually a letter (é, 日),
// and "myapp" must not admit "myappé" any more than "myapp2"
// (TestPrefixAllowed_NonASCIIIsNotABoundary).
func isAlnumByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b >= 0x80
}

// PrefixAllowed reports whether ref is permitted by an allowed-refs prefix allowlist: an
// empty list places no restriction; otherwise ref must equal one of the entries, or
// extend one at an explicit segment boundary — never merely share a prefix with one. A
// guardrail on top of the backend admin identity's own privileges.
//
// #G46: a raw strings.HasPrefix let an allowed_refs entry of "myapp" also admit
// "myapp2"/"myappadmin" — an unintended superset an operator who configured "myapp"
// (without a trailing delimiter) would not expect. The match must now land on an
// explicit boundary: either the configured prefix's own last character is already
// non-alphanumeric (the pre-existing convention of e.g. "app_" already relies on this —
// the operator's own choice already delimits it), or ref's very next character after the
// prefix is.
func PrefixAllowed(allowed []string, ref string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, p := range allowed {
		if p == "" {
			continue
		}
		if ref == p {
			return true
		}
		if !strings.HasPrefix(ref, p) {
			continue
		}
		if !isAlnumByte(p[len(p)-1]) || !isAlnumByte(ref[len(p)]) {
			return true
		}
	}
	return false
}

// isBareGUID reports whether s is exactly 8-4-4-4-12 ASCII hex digits separated by
// hyphens. Any other byte (including non-ASCII, whitespace, control characters, dots
// and the path/query metacharacters) fails.
func isBareGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}

// ValidateAzureRef checks ref against the Graph-path-safety and allowed_refs rules that
// AzureAppSecretExecutor.GenerateUpstream (internal/rotation/azure.go) applies before it
// ever reaches the Microsoft Graph client. Extracted so the invariant — a ref containing
// a path/query metacharacter is always rejected before any upstream call — can be fuzzed
// as a pure function; GenerateUpstream itself stays in package rotation because it also
// performs real Graph I/O once validation passes. name is the backend's name, used only
// to format the allowed_refs error the same way GenerateUpstream always has.
//
// ref is interpolated into the Graph URL path by GenerateUpstream; an app object id is a
// GUID, so accept only that shape (8-4-4-4-12 hex digits, no braces) rather than trying
// to list every dangerous character. Without this, a crafted ref that begins with an
// allowed prefix (e.g. "<allowed-guid>/../<victim-guid>") could path-traverse to a
// different application and defeat allowed_refs.
func ValidateAzureRef(name, ref string, allowedRefs []string) error {
	if ref == "" {
		return fmt.Errorf("azure-app: application object id (ref) is required")
	}
	if !isBareGUID(ref) {
		return fmt.Errorf("azure-app: invalid application object id %q (must be a bare GUID)", ref)
	}
	if len(allowedRefs) == 0 {
		return fmt.Errorf("azure-app: backend %q has no allowed_refs configured — refusing to rotate (fail-closed)", name)
	}
	if !PrefixAllowed(allowedRefs, ref) {
		return fmt.Errorf("azure-app: application %q is not permitted by this backend's allowed_refs", ref)
	}
	return nil
}
