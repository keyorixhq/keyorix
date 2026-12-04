// secret_tags.go — free-form tags on a secret, for organization and (follow-up)
// tag-based search. Tags are lowercase, trimmed, de-duplicated labels shared across
// secrets (a global Tag table, associated per secret). Get requires read on the
// secret; Set requires write. Setting replaces the secret's whole tag set and is
// audited. Tags are metadata only — they never carry or reveal a secret value.
package core

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

const (
	maxSecretTags   = 20 // most tags one secret may carry
	maxSecretTagLen = 50 // longest a single tag may be
)

// EventSecretTagsUpdated is audited when a secret's tag set changes.
const EventSecretTagsUpdated = "secret.tags_updated"

// GetSecretTags returns the secret's tags (sorted). The actor must be able to read it.
func (c *KeyorixCore) GetSecretTags(ctx context.Context, secretID, actorID uint) ([]string, error) {
	if _, err := c.EnforceSecretReadPermission(ctx, secretID, actorID); err != nil {
		return nil, err
	}
	tags, err := c.storage.GetSecretTags(ctx, secretID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	return tags, nil
}

// SetSecretTags replaces the secret's tags with the normalized input and returns the
// stored set. The actor must be able to write the secret. Tag names are trimmed,
// lowercased, de-duplicated, and bounded (≤20 tags, ≤50 chars each); empties are
// dropped. Audited as secret.tags_updated.
func (c *KeyorixCore) SetSecretTags(ctx context.Context, secretID, actorID uint, tags []string) ([]string, error) {
	if err := refuseMachineActor(ctx, actorID); err != nil { // #4162
		return nil, err
	}
	if err := c.requireActorActive(ctx, actorID); err != nil { // #4159
		return nil, err
	}
	if err := c.enforceSecretWriteGate(ctx, secretID, actorID, SecretActionUpdateMetadata, SecretActionUpdateMetadata); err != nil { // #4508
		return nil, err
	}
	normalized, err := normalizeTags(tags)
	if err != nil {
		return nil, err
	}
	if err := c.storage.SetSecretTags(ctx, secretID, normalized); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	uid := actorID
	sid := secretID
	c.writeAuditEvent(ctx, EventSecretTagsUpdated, &uid, &sid,
		fmt.Sprintf("set %d tag(s) on %s", len(normalized), c.auditRef(ctx, c.storage, auditKindSecret, secretID)))
	return normalized, nil
}

// normalizeTags trims, lowercases, de-duplicates (preserving first-seen order), and
// bounds a tag list. Returns a validation error if a tag is too long, contains a
// control character (NUL included) inside the trimmed value or invalid UTF-8, or
// there are too many. Leading and trailing whitespace (tab, CR, LF) is trimmed, not
// refused. A rejected
// tag is never quoted back: the error names its position in the input, so a value
// pasted into a tag field is not echoed into the response or the log (fuzz-corpus#227,
// the same rule as fuzz-corpus#186 for names).
func normalizeTags(in []string) ([]string, error) {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for i, raw := range in {
		// UTF-8 is checked on the raw text: ToLower would turn invalid bytes into
		// U+FFFD and hide them, and PostgreSQL rejects both NUL and invalid UTF-8 in text.
		if !utf8.ValidString(raw) {
			return nil, errSecretInvalidf("%s: tag %d contains a control character or invalid UTF-8", i18n.T("ErrorValidation", nil), i+1)
		}
		// Trim first (#5066): a trailing tab, CRLF or NEL is padding, as it was before
		// #4965, so only a control character left inside the trimmed value is refused.
		t := strings.TrimSpace(raw)
		if strings.IndexFunc(t, unicode.IsControl) >= 0 {
			return nil, errSecretInvalidf("%s: tag %d contains a control character or invalid UTF-8", i18n.T("ErrorValidation", nil), i+1)
		}
		t = strings.ToLower(t)
		if t == "" {
			continue
		}
		if len(t) > maxSecretTagLen {
			return nil, errSecretInvalidf("%s: tag %d exceeds %d characters", i18n.T("ErrorValidation", nil), i+1, maxSecretTagLen)
		}
		if seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	if len(out) > maxSecretTags {
		return nil, errSecretInvalidf("%s: at most %d tags per secret", i18n.T("ErrorValidation", nil), maxSecretTags)
	}
	sort.Strings(out)
	return out, nil
}

// tagWriteFailureLogLine is the operator-log line for a create whose best-effort tag
// write failed. It carries the secret id and, for a PostgreSQL error, the SQLSTATE
// code (a server constant), never the secret name or the error text: the text of a
// storage error quotes the rejected tag and the driver message (fuzz-corpus#227).
func tagWriteFailureLogLine(secretID uint, err error) string {
	cause := "storage error"
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code != "" {
		cause = "sqlstate " + pgErr.Code
	}
	return fmt.Sprintf("warning: secret %d created successfully but tags could not be set (%s)", secretID, cause)
}
