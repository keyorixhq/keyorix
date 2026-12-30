package auditverify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// RetentionAnchor is this package's own representation of an authenticated
// retention re-anchor point (ADR-029 / audit_retention_anchor.go): the new
// earliest surviving row's id/prev_hash/entry_hash after a purge reached
// into the chained region. Deliberately not
// internal/core/storage.AuditChainAnchor.
type RetentionAnchor struct {
	RowID     uint64
	PrevHash  string
	EntryHash string
	// PurgedEvents is the cumulative count of chained rows removed by
	// sanctioned purges, covered by the anchor's signature (v2 layout, #3257);
	// 0 for a v1 anchor.
	PurgedEvents int64
}

// PurgedBreak is the purged break a v4 retention anchor carries (#5926): a
// retention purge removed rows of a chain that did not verify. Mirrors
// internal/core/storage.AuditPurgedBreak.
type PurgedBreak struct {
	FirstBrokenID uint64
	Kind          string // "link" or "row"
	Purges        int64
}

// PurgedBreakReason is the verdict text while an authenticated anchor carries
// a purged break — word for word internal/core.purgedBreakReason.
func PurgedBreakReason(rowID uint64, b PurgedBreak) string {
	return fmt.Sprintf("a retention purge removed rows of a broken audit chain (first broken #%d, %s break; %d purge(s)); "+
		"the signed retention anchor at #%d keeps the break, and the removed rows can no longer be re-verified (ADR-134 segment restart)",
		b.FirstBrokenID, b.Kind, b.Purges, rowID)
}

// auditRetentionAnchorSep matches internal/core.auditRetentionAnchorSep —
// \x1f, not \x00, for the same PostgreSQL text-column reason as the
// high-water mark.
const auditRetentionAnchorSep = "\x1f"

// retentionAnchorCanonical is the exact byte string signed/verified for a
// retention anchor. The "retanchor-v1" prefix domain-separates it from
// checkpointCanonical/the high-water layout — byte-identical
// reimplementation of internal/core.auditRetentionAnchorCanonical.
func retentionAnchorCanonical(rowID uint64, prevHash, entryHash, keyVersion string) string {
	return fmt.Sprintf("retanchor-v1\x00%d\x00%s\x00%s\x00%s", rowID, prevHash, entryHash, keyVersion)
}

// retentionAnchorCanonicalV2 is the signed byte string of a v2 anchor (with
// the cumulative purged count) — byte-identical reimplementation of
// internal/core.auditRetentionAnchorCanonicalV2. Its "retanchor-v2" prefix
// domain-separates it from the v1 layout.
func retentionAnchorCanonicalV2(rowID uint64, prevHash, entryHash string, purged int64, keyVersion string) string {
	return fmt.Sprintf("retanchor-v2\x00%d\x00%s\x00%s\x00%d\x00%s", rowID, prevHash, entryHash, purged, keyVersion)
}

// SignRetentionAnchorV2 computes the hex HMAC-SHA256 over a v2 anchor's fields
// — mirrors internal/core.signRetentionAnchorV2WithVersion.
func SignRetentionAnchorV2(rowID uint64, prevHash, entryHash string, purged int64, keyVersion string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(retentionAnchorCanonicalV2(rowID, prevHash, entryHash, purged, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// retentionAnchorCanonicalV3 is the signed byte string of a v3 anchor: a v2
// anchor bound to a deployment id — byte-identical reimplementation of
// internal/core.auditRetentionAnchorCanonicalV3.
func retentionAnchorCanonicalV3(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, keyVersion string) string {
	return fmt.Sprintf("retanchor-v3\x00%s\x00%d\x00%s\x00%s\x00%d\x00%s", deploymentID, rowID, prevHash, entryHash, purged, keyVersion)
}

// SignRetentionAnchorV3 computes the hex HMAC-SHA256 over a v3 anchor's fields
// — mirrors internal/core.signRetentionAnchorV3WithVersion.
func SignRetentionAnchorV3(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, keyVersion string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(retentionAnchorCanonicalV3(deploymentID, rowID, prevHash, entryHash, purged, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// EncodeRetentionAnchorV3 serializes a v3 anchor value (internal/core.
// auditRetentionAnchorValueV3): "v3", the deployment id, then the v2 fields.
func EncodeRetentionAnchorV3(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, keyVersion, sig string) string {
	return strings.Join([]string{"v3", deploymentID, strconv.FormatUint(rowID, 10), prevHash, entryHash,
		strconv.FormatInt(purged, 10), keyVersion, sig}, auditRetentionAnchorSep)
}

// retentionAnchorCanonicalV4 is the signed byte string of a v4 anchor (a v3
// anchor whose deployment id may be empty, plus the purged break) —
// byte-identical reimplementation of internal/core.auditRetentionAnchorCanonicalV4.
func retentionAnchorCanonicalV4(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, b PurgedBreak, keyVersion string) string {
	return fmt.Sprintf("retanchor-v4\x00%s\x00%d\x00%s\x00%s\x00%d\x00%d\x00%s\x00%d\x00%s",
		deploymentID, rowID, prevHash, entryHash, purged, b.FirstBrokenID, b.Kind, b.Purges, keyVersion)
}

// SignRetentionAnchorV4 computes the hex HMAC-SHA256 over a v4 anchor's fields
// — mirrors internal/core.signRetentionAnchorV4WithVersion.
func SignRetentionAnchorV4(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, b PurgedBreak, keyVersion string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(retentionAnchorCanonicalV4(deploymentID, rowID, prevHash, entryHash, purged, b, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// EncodeRetentionAnchorV4 serializes a v4 anchor value (internal/core.
// auditRetentionAnchorValueV4).
func EncodeRetentionAnchorV4(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, b PurgedBreak, keyVersion, sig string) string {
	return strings.Join([]string{"v4", deploymentID, strconv.FormatUint(rowID, 10), prevHash, entryHash,
		strconv.FormatInt(purged, 10), strconv.FormatUint(b.FirstBrokenID, 10), b.Kind, strconv.FormatInt(b.Purges, 10),
		keyVersion, sig}, auditRetentionAnchorSep)
}

// retentionAnchorCanonicalV4P is the signed byte string of a v4p anchor (the
// v4 fields, the break possibly none, plus the publication marker id) —
// byte-identical reimplementation of internal/core.auditRetentionAnchorCanonicalV4P.
func retentionAnchorCanonicalV4P(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, b PurgedBreak, pubSince uint64, keyVersion string) string {
	return fmt.Sprintf("retanchor-v4p\x00%s\x00%d\x00%s\x00%s\x00%d\x00%d\x00%s\x00%d\x00%d\x00%s",
		deploymentID, rowID, prevHash, entryHash, purged, b.FirstBrokenID, b.Kind, b.Purges, pubSince, keyVersion)
}

// SignRetentionAnchorV4P computes the hex HMAC-SHA256 over a v4p anchor's
// fields — mirrors internal/core.signRetentionAnchorV4PWithVersion. b is the
// zero PurgedBreak when the anchor carries none.
func SignRetentionAnchorV4P(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, b PurgedBreak, pubSince uint64, keyVersion string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(retentionAnchorCanonicalV4P(deploymentID, rowID, prevHash, entryHash, purged, b, pubSince, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// EncodeRetentionAnchorV4P serializes a v4p anchor value (internal/core.
// auditRetentionAnchorValueV4P): the stored "v4" tag with twelve fields.
func EncodeRetentionAnchorV4P(deploymentID string, rowID uint64, prevHash, entryHash string, purged int64, b PurgedBreak, pubSince uint64, keyVersion, sig string) string {
	return strings.Join([]string{"v4", deploymentID, strconv.FormatUint(rowID, 10), prevHash, entryHash,
		strconv.FormatInt(purged, 10), strconv.FormatUint(b.FirstBrokenID, 10), b.Kind, strconv.FormatInt(b.Purges, 10),
		strconv.FormatUint(pubSince, 10), keyVersion, sig}, auditRetentionAnchorSep)
}

// StoredRetentionAnchor is a parsed, not yet authenticated retention anchor
// value in any layout.
type StoredRetentionAnchor struct {
	Layout       string       // "v1", "v2", "v3", "v4" or "v4p"
	DeploymentID string       // v3, v4 and v4p only (v4, v4p: empty when unbound)
	PurgedBreak  *PurgedBreak // v4, and v4p when it carries one
	// PublicationSince is the publication marker id a v4p anchor carries.
	PublicationSince uint64
	RowID            uint64
	PrevHash         string
	EntryHash        string
	PurgedEvents     int64 // always 0 for v1
	KeyVersion       string
	Signature        string
}

// ParseRetentionAnchorValue parses a stored "audit_retention_anchor" value in
// the v1 to v4p layout. ok is false on any malformed value (treated as "no
// anchor"), including a negative purged count, an invalid deployment id or a
// malformed purged break — same contract as
// internal/core.parseAuditRetentionAnchor.
func ParseRetentionAnchorValue(val string) (StoredRetentionAnchor, bool) {
	parts := strings.Split(val, auditRetentionAnchorSep)
	if len(parts) == 11 && parts[0] == "v4" {
		return parseRetentionAnchorV4(parts)
	}
	if len(parts) == 12 && parts[0] == "v4" {
		return parseRetentionAnchorV4P(parts)
	}
	if len(parts) == 8 && parts[0] == "v3" {
		if !ValidDeploymentID(parts[1]) {
			return StoredRetentionAnchor{}, false
		}
		a, ok := ParseRetentionAnchorValue(strings.Join(append([]string{"v2"}, parts[2:]...), auditRetentionAnchorSep))
		if !ok {
			return StoredRetentionAnchor{}, false
		}
		a.Layout, a.DeploymentID = "v3", parts[1]
		return a, true
	}
	if len(parts) == 6 && parts[0] == "v1" {
		rowID, prevHash, entryHash, keyVersion, sig, ok := ParseRetentionAnchor(val)
		if !ok {
			return StoredRetentionAnchor{}, false
		}
		return StoredRetentionAnchor{Layout: "v1", RowID: rowID, PrevHash: prevHash, EntryHash: entryHash,
			KeyVersion: keyVersion, Signature: sig}, true
	}
	if len(parts) != 7 || parts[0] != "v2" {
		return StoredRetentionAnchor{}, false
	}
	id, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || id == 0 {
		return StoredRetentionAnchor{}, false
	}
	purged, err := strconv.ParseInt(parts[4], 10, 64)
	if err != nil || purged < 0 {
		return StoredRetentionAnchor{}, false
	}
	return StoredRetentionAnchor{Layout: "v2", RowID: id, PrevHash: parts[2], EntryHash: parts[3],
		PurgedEvents: purged, KeyVersion: parts[5], Signature: parts[6]}, true
}

// parseRetentionAnchorV4 parses the 11 fields of a v4 value.
func parseRetentionAnchorV4(parts []string) (StoredRetentionAnchor, bool) {
	if parts[1] != "" && !ValidDeploymentID(parts[1]) {
		return StoredRetentionAnchor{}, false
	}
	first, err := strconv.ParseUint(parts[6], 10, 32)
	if err != nil || first == 0 || (parts[7] != "link" && parts[7] != "row") {
		return StoredRetentionAnchor{}, false
	}
	n, err := strconv.ParseInt(parts[8], 10, 64)
	if err != nil || n < 1 {
		return StoredRetentionAnchor{}, false
	}
	a, ok := ParseRetentionAnchorValue(strings.Join([]string{"v2", parts[2], parts[3], parts[4], parts[5], parts[9], parts[10]}, auditRetentionAnchorSep))
	if !ok {
		return StoredRetentionAnchor{}, false
	}
	a.Layout, a.DeploymentID = "v4", parts[1]
	a.PurgedBreak = &PurgedBreak{FirstBrokenID: first, Kind: parts[7], Purges: n}
	return a, true
}

// parseRetentionAnchorV4P parses the 12 fields of a v4p value (mirrors
// internal/core.parseAuditRetentionAnchorV4P).
func parseRetentionAnchorV4P(parts []string) (StoredRetentionAnchor, bool) {
	pub, err := strconv.ParseUint(parts[9], 10, 32)
	if err != nil || pub == 0 {
		return StoredRetentionAnchor{}, false
	}
	brk := parts[6:9]
	noBreak := brk[0] == "0" && brk[1] == "" && brk[2] == "0"
	if noBreak {
		brk = []string{"1", "link", "1"}
	}
	a, ok := parseRetentionAnchorV4(append(append(append([]string{}, parts[:6]...), brk...), parts[10], parts[11]))
	if !ok {
		return StoredRetentionAnchor{}, false
	}
	a.Layout, a.PublicationSince = "v4p", pub
	if noBreak {
		a.PurgedBreak = nil
	}
	return a, true
}

// SigMatches reports whether a's signature is the valid HMAC, under key, over
// the canonical bytes of a's own layout.
func (a StoredRetentionAnchor) SigMatches(key []byte) bool {
	switch a.Layout {
	case "v1":
		return RetentionAnchorSigMatches(a.RowID, a.PrevHash, a.EntryHash, a.KeyVersion, a.Signature, key)
	case "v3":
		computed := SignRetentionAnchorV3(a.DeploymentID, a.RowID, a.PrevHash, a.EntryHash, a.PurgedEvents, a.KeyVersion, key)
		return hmac.Equal([]byte(computed), []byte(a.Signature))
	case "v4":
		computed := SignRetentionAnchorV4(a.DeploymentID, a.RowID, a.PrevHash, a.EntryHash, a.PurgedEvents, *a.PurgedBreak, a.KeyVersion, key)
		return hmac.Equal([]byte(computed), []byte(a.Signature))
	case "v4p":
		var b PurgedBreak
		if a.PurgedBreak != nil {
			b = *a.PurgedBreak
		}
		computed := SignRetentionAnchorV4P(a.DeploymentID, a.RowID, a.PrevHash, a.EntryHash, a.PurgedEvents, b, a.PublicationSince, a.KeyVersion, key)
		return hmac.Equal([]byte(computed), []byte(a.Signature))
	}
	computed := SignRetentionAnchorV2(a.RowID, a.PrevHash, a.EntryHash, a.PurgedEvents, a.KeyVersion, key)
	return hmac.Equal([]byte(computed), []byte(a.Signature))
}

// SignRetentionAnchor computes the hex HMAC-SHA256 over the v1 anchor fields
// under the given key/keyVersion — mirrors
// internal/core.signRetentionAnchorWithVersion.
func SignRetentionAnchor(rowID uint64, prevHash, entryHash, keyVersion string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(retentionAnchorCanonical(rowID, prevHash, entryHash, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// ParseRetentionAnchor parses a v1-layout (pre-#3257) stored
// "audit_retention_anchor" value into its fields; ok is false on any other
// value. Use ParseRetentionAnchorValue for a value in either layout.
func ParseRetentionAnchor(val string) (rowID uint64, prevHash, entryHash, keyVersion, sig string, ok bool) {
	parts := strings.Split(val, auditRetentionAnchorSep)
	if len(parts) != 6 || parts[0] != "v1" {
		return 0, "", "", "", "", false
	}
	id, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || id == 0 {
		return 0, "", "", "", "", false
	}
	return id, parts[2], parts[3], parts[4], parts[5], true
}

// RetentionAnchorSigMatches reports whether sig is the valid HMAC over the v1
// anchor fields under key/keyVersion.
func RetentionAnchorSigMatches(rowID uint64, prevHash, entryHash, keyVersion, sig string, key []byte) bool {
	computed := SignRetentionAnchor(rowID, prevHash, entryHash, keyVersion, key)
	return hmac.Equal([]byte(computed), []byte(sig))
}
