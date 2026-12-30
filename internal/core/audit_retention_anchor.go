// audit_retention_anchor.go — chain re-anchor for retention-purge compatibility
// (ADR-029).
//
// The audit hash chain (local_audit_chain.go) always starts at auditGenesisHash
// — the true first-ever row. Once a retention purge (PurgeAuditLogs) hard-
// deletes the earliest rows, the new earliest surviving row still carries a
// real prev_hash pointing at its now-deleted predecessor, so a bare re-walk
// from genesis reports a broken chain forever — indistinguishable from real
// tampering, and permanently disabling both VerifyAuditChain and
// WriteAuditCheckpoint (which refuses to sign over a broken chain).
//
// A retention anchor closes that gap: it records that a purge was sanctioned by
// persisting the new earliest surviving row's id/prev_hash/entry_hash, HMAC-
// signed with the same checkpoint signing key (KEK-derived, held in memory by
// this process only — the database/DBA does not have it, mirroring
// audit_checkpoint.go's own signing key). A DB-level actor cannot forge an
// anchor claiming an arbitrary gap is fine: without the key, any forged value
// fails signature verification and is ignored, and the walk then requires
// genesis again — the existing, safe (if inconvenient) failure mode.
//
// Persisted as a SINGLE overwritten system_metadata row (like the high-water
// mark, auditHighWaterKey) — it always reflects the earliest surviving row as
// of the MOST RECENT purge that reached into the chained (post-ADR-029)
// region, so an older anchor can never be replayed to claim a LARGER surviving
// prefix than what a subsequent purge actually left: any mismatch between the
// anchor's claimed row and the live earliest row is reported as a broken
// chain (see local_audit_chain.go's VerifyAuditChain), never silently trusted.
//
// Purged count (#3257, layout v2): the anchor also carries purged_events, the
// cumulative number of CHAINED rows removed by sanctioned purges, covered by
// the same HMAC and written in the same transaction as the DELETE. Checkpoints
// certify chained + purged, and the checkpoint/high-water checks compare the
// live chained count plus this number against the certified one, so a purge
// below a certified count is not reported as truncation while any removal the
// anchor does not cover still is. A v1 anchor (written before #3257) has no
// count and authenticates as purged = 0 — the pre-#3257 behaviour.
//
// Purged break (#5926, layout v4): a purge that removes rows of a chain that
// does not verify signs that fact into the anchor (first broken row, kind,
// number of such purges), so the break outlives the rows. Both verifiers
// report the chain broken while the anchor carries it; later purges and key
// changes carry it forward. A binary that predates v4 cannot parse the value,
// ignores the anchor and walks from genesis, which fails at the first
// survivor: an older binary never reads such a chain as valid either.
//
// Publication fact (INFOSEC-AUDIT-ANCHOR-1, D2 of FABLE-INFOSEC-AUDIT-1,
// layout "v4p"): once anchor publication (ADR-127) has been on, an empty
// anchor directory is evidence. The marker event that records it is an
// ordinary audit row, so a retention purge removes it; the purge therefore
// signs the marker's id into the anchor, and later purges and key changes
// carry it. The value keeps the stored "v4" tag with a twelfth field (the
// break fields may then be empty), so the PostgreSQL layout trigger
// (internal/storage/store/audit_retention_anchor_trigger.go), which keys on
// the tag, refuses an older binary's v2 write over it without a change there.
// Its signed form has its own "retanchor-v4p" prefix. An older binary cannot
// parse the twelve fields and walks from genesis, which fails closed.
package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// auditRetentionAnchorKey is the system_metadata key holding the signed
// retention re-anchor.
const auditRetentionAnchorKey = "audit_retention_anchor" // #nosec G101 -- metadata key name, not a credential

// auditRetentionAnchorSep separates fields in the persisted value. Must not be
// "\x00": PostgreSQL text/varchar columns reject an embedded NUL byte outright
// (see auditHighWaterSep's doc comment for the same constraint on the
// high-water mark, which this mirrors).
const auditRetentionAnchorSep = "\x1f"

// auditRetentionAnchorCanonical is the exact byte string signed/verified for a
// retention anchor. The "retanchor-v1" prefix domain-separates it from
// checkpointCanonical and auditHighWaterValue's own layouts — an HMAC valid for
// one of those must never also verify as a valid retention anchor, or vice
// versa, even though all three share the same underlying signing key.
func auditRetentionAnchorCanonical(rowID uint, prevHash, entryHash, keyVersion string) string {
	return fmt.Sprintf("retanchor-v1\x00%d\x00%s\x00%s\x00%s", rowID, prevHash, entryHash, keyVersion)
}

// auditRetentionAnchorCanonicalV2 is the signed byte string of a v2 anchor:
// v1's fields plus the cumulative purged count. Its own "retanchor-v2" prefix
// keeps the two layouts apart, so a v2 signature never verifies as a v1 anchor
// (which would drop the count) and a v1 signature never verifies as a v2
// anchor with a count the signer never saw.
func auditRetentionAnchorCanonicalV2(rowID uint, prevHash, entryHash string, purged int64, keyVersion string) string {
	return fmt.Sprintf("retanchor-v2\x00%d\x00%s\x00%s\x00%d\x00%s", rowID, prevHash, entryHash, purged, keyVersion)
}

// auditRetentionAnchorCanonicalV3 is the signed byte string of a v3 anchor: a
// v2 anchor bound to a deployment id (audit_deployment_binding.go). Its
// "retanchor-v3" prefix keeps it apart from the v1 and v2 layouts.
func auditRetentionAnchorCanonicalV3(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, keyVersion string) string {
	return fmt.Sprintf("retanchor-v3\x00%s\x00%d\x00%s\x00%s\x00%d\x00%s", deploymentID, rowID, prevHash, entryHash, purged, keyVersion)
}

// auditRetentionAnchorCanonicalV4 is the signed byte string of a v4 anchor: a
// v3 anchor (the deployment id may be empty: unbound) plus the purged break.
// Its "retanchor-v4" prefix keeps it apart from every older layout, so a v4
// signature never verifies as an older anchor without the break.
func auditRetentionAnchorCanonicalV4(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, brk storage.AuditPurgedBreak, keyVersion string) string {
	return fmt.Sprintf("retanchor-v4\x00%s\x00%d\x00%s\x00%s\x00%d\x00%d\x00%s\x00%d\x00%s",
		deploymentID, rowID, prevHash, entryHash, purged, brk.FirstBrokenID, brk.Kind, brk.Purges, keyVersion)
}

// auditRetentionAnchorCanonicalV4P is the signed byte string of a v4p anchor:
// the v4 fields (the break may be none: 0, "", 0) plus the id of the
// publication marker event. Its "retanchor-v4p" prefix keeps it apart from
// every other layout, so dropping the field never leaves a valid signature.
func auditRetentionAnchorCanonicalV4P(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, brk storage.AuditPurgedBreak, pubSince uint, keyVersion string) string {
	return fmt.Sprintf("retanchor-v4p\x00%s\x00%d\x00%s\x00%s\x00%d\x00%d\x00%s\x00%d\x00%d\x00%s",
		deploymentID, rowID, prevHash, entryHash, purged, brk.FirstBrokenID, brk.Kind, brk.Purges, pubSince, keyVersion)
}

// signRetentionAnchorWithVersion computes the HMAC over the anchor fields under
// the given key_version label (not necessarily the current one — see
// loadAuditRetentionAnchor, which recomputes under a STORED key_version purely
// to tell an actual tamper apart from a stale anchor left by a signing-key
// rotation; either way c.auditCkptKey is the only key bytes this process has).
func (c *KeyorixCore) signRetentionAnchorWithVersion(rowID uint, prevHash, entryHash, keyVersion string) string {
	mac := hmac.New(sha256.New, c.auditCkptKey)
	mac.Write([]byte(auditRetentionAnchorCanonical(rowID, prevHash, entryHash, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// signRetentionAnchorV2WithVersion is the v2 counterpart of
// signRetentionAnchorWithVersion.
func (c *KeyorixCore) signRetentionAnchorV2WithVersion(rowID uint, prevHash, entryHash string, purged int64, keyVersion string) string {
	mac := hmac.New(sha256.New, c.auditCkptKey)
	mac.Write([]byte(auditRetentionAnchorCanonicalV2(rowID, prevHash, entryHash, purged, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// signRetentionAnchorV2 signs a fresh v2 anchor under the CURRENT signing
// key/version.
func (c *KeyorixCore) signRetentionAnchorV2(rowID uint, prevHash, entryHash string, purged int64) string {
	return c.signRetentionAnchorV2WithVersion(rowID, prevHash, entryHash, purged, c.auditCkptKeyVersion)
}

// signRetentionAnchorV3WithVersion is the v3 counterpart of
// signRetentionAnchorV2WithVersion.
func (c *KeyorixCore) signRetentionAnchorV3WithVersion(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, keyVersion string) string {
	mac := hmac.New(sha256.New, c.auditCkptKey)
	mac.Write([]byte(auditRetentionAnchorCanonicalV3(deploymentID, rowID, prevHash, entryHash, purged, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// signRetentionAnchorV4WithVersion is the v4 counterpart of
// signRetentionAnchorV3WithVersion.
func (c *KeyorixCore) signRetentionAnchorV4WithVersion(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, brk storage.AuditPurgedBreak, keyVersion string) string {
	mac := hmac.New(sha256.New, c.auditCkptKey)
	mac.Write([]byte(auditRetentionAnchorCanonicalV4(deploymentID, rowID, prevHash, entryHash, purged, brk, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// signRetentionAnchorV4PWithVersion is the v4p counterpart of
// signRetentionAnchorV4WithVersion.
func (c *KeyorixCore) signRetentionAnchorV4PWithVersion(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, brk storage.AuditPurgedBreak, pubSince uint, keyVersion string) string {
	mac := hmac.New(sha256.New, c.auditCkptKey)
	mac.Write([]byte(auditRetentionAnchorCanonicalV4P(deploymentID, rowID, prevHash, entryHash, purged, brk, pubSince, keyVersion)))
	return hex.EncodeToString(mac.Sum(nil))
}

// auditRetentionAnchorValue serializes a v1 (pre-#3257, no purged count)
// retention anchor. Nothing writes this layout any more; it is kept so tests
// can produce the value an older server left behind.
func auditRetentionAnchorValue(rowID uint, prevHash, entryHash, keyVersion, sig string) string {
	return strings.Join([]string{
		"v1",
		strconv.FormatUint(uint64(rowID), 10),
		prevHash,
		entryHash,
		keyVersion,
		sig,
	}, auditRetentionAnchorSep)
}

// auditRetentionAnchorValueV2 serializes a v2 retention anchor (with the
// cumulative purged count) for persistence via SetSystemMetadata.
func auditRetentionAnchorValueV2(rowID uint, prevHash, entryHash string, purged int64, keyVersion, sig string) string {
	return strings.Join([]string{
		"v2",
		strconv.FormatUint(uint64(rowID), 10),
		prevHash,
		entryHash,
		strconv.FormatInt(purged, 10),
		keyVersion,
		sig,
	}, auditRetentionAnchorSep)
}

// auditRetentionAnchorValueV3 serializes a v3 retention anchor: "v3", the
// deployment id, then the v2 fields.
func auditRetentionAnchorValueV3(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, keyVersion, sig string) string {
	return strings.Join([]string{
		"v3",
		deploymentID,
		strconv.FormatUint(uint64(rowID), 10),
		prevHash,
		entryHash,
		strconv.FormatInt(purged, 10),
		keyVersion,
		sig,
	}, auditRetentionAnchorSep)
}

// auditRetentionAnchorValueV4 serializes a v4 retention anchor: "v4", the
// deployment id (empty when unbound), the v2 fields up to the purged count,
// the purged break, then the key version and signature.
func auditRetentionAnchorValueV4(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, brk storage.AuditPurgedBreak, keyVersion, sig string) string {
	return strings.Join([]string{
		"v4",
		deploymentID,
		strconv.FormatUint(uint64(rowID), 10),
		prevHash,
		entryHash,
		strconv.FormatInt(purged, 10),
		strconv.FormatUint(uint64(brk.FirstBrokenID), 10),
		brk.Kind,
		strconv.FormatInt(brk.Purges, 10),
		keyVersion,
		sig,
	}, auditRetentionAnchorSep)
}

// auditRetentionAnchorValueV4P serializes a v4p anchor: the v4 fields (an
// absent break as 0, "", 0) with the publication marker id before the key
// version, under the stored "v4" tag.
func auditRetentionAnchorValueV4P(deploymentID string, rowID uint, prevHash, entryHash string, purged int64, brk storage.AuditPurgedBreak, pubSince uint, keyVersion, sig string) string {
	return strings.Join([]string{
		"v4",
		deploymentID,
		strconv.FormatUint(uint64(rowID), 10),
		prevHash,
		entryHash,
		strconv.FormatInt(purged, 10),
		strconv.FormatUint(uint64(brk.FirstBrokenID), 10),
		brk.Kind,
		strconv.FormatInt(brk.Purges, 10),
		strconv.FormatUint(uint64(pubSince), 10),
		keyVersion,
		sig,
	}, auditRetentionAnchorSep)
}

// validPurgedBreakKind reports whether kind is one a purge writes.
func validPurgedBreakKind(kind string) bool {
	return kind == "link" || kind == "row"
}

// storedRetentionAnchor is a parsed, NOT yet authenticated anchor value.
type storedRetentionAnchor struct {
	layout     string                    // "v1", "v2", "v3", "v4" or "v4p"
	deployment string                    // v3, v4 and v4p only (v4, v4p: empty when unbound)
	brk        *storage.AuditPurgedBreak // v4, and v4p when it carries one
	pubSince   uint                      // v4p only: the publication marker's id
	rowID      uint
	prevHash   string
	entryHash  string
	purged     int64 // always 0 for v1
	keyVersion string
	sig        string
}

// parseAuditRetentionAnchor parses a stored value (v1 to v4p layout) back
// into its fields. ok is false on any malformed value (treated as "no
// anchor"), including a negative purged count, an invalid deployment id or a
// malformed purged break.
func parseAuditRetentionAnchor(val string) (a storedRetentionAnchor, ok bool) {
	parts := strings.Split(val, auditRetentionAnchorSep)
	if len(parts) == 11 && parts[0] == "v4" {
		return parseAuditRetentionAnchorV4(parts)
	}
	if len(parts) == 12 && parts[0] == "v4" {
		return parseAuditRetentionAnchorV4P(parts)
	}
	var dep string
	if len(parts) == 8 && parts[0] == "v3" {
		if dep = parts[1]; !validAuditDeploymentID(dep) {
			return storedRetentionAnchor{}, false
		}
		parts = append([]string{"v2"}, parts[2:]...)
	}
	switch {
	case len(parts) == 6 && parts[0] == "v1":
		a = storedRetentionAnchor{layout: "v1", prevHash: parts[2], entryHash: parts[3], keyVersion: parts[4], sig: parts[5]}
	case len(parts) == 7 && parts[0] == "v2":
		purged, err := strconv.ParseInt(parts[4], 10, 64)
		if err != nil || purged < 0 {
			return storedRetentionAnchor{}, false
		}
		a = storedRetentionAnchor{layout: "v2", prevHash: parts[2], entryHash: parts[3], purged: purged, keyVersion: parts[5], sig: parts[6]}
	default:
		return storedRetentionAnchor{}, false
	}
	id, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || id == 0 {
		return storedRetentionAnchor{}, false
	}
	a.rowID = uint(id)
	if dep != "" {
		a.layout, a.deployment = "v3", dep
	}
	return a, true
}

// parseAuditRetentionAnchorV4 parses the 11 fields of a v4 value.
func parseAuditRetentionAnchorV4(parts []string) (storedRetentionAnchor, bool) {
	dep := parts[1]
	if dep != "" && !validAuditDeploymentID(dep) {
		return storedRetentionAnchor{}, false
	}
	first, err := strconv.ParseUint(parts[6], 10, 32)
	if err != nil || first == 0 || !validPurgedBreakKind(parts[7]) {
		return storedRetentionAnchor{}, false
	}
	n, err := strconv.ParseInt(parts[8], 10, 64)
	if err != nil || n < 1 {
		return storedRetentionAnchor{}, false
	}
	a, ok := parseAuditRetentionAnchor(strings.Join([]string{"v2", parts[2], parts[3], parts[4], parts[5], parts[9], parts[10]}, auditRetentionAnchorSep))
	if !ok {
		return storedRetentionAnchor{}, false
	}
	a.layout, a.deployment = "v4", dep
	a.brk = &storage.AuditPurgedBreak{FirstBrokenID: uint(first), Kind: parts[7], Purges: n}
	return a, true
}

// parseAuditRetentionAnchorV4P parses the 12 fields of a v4p value: a v4
// value whose break may be none (0, "", 0) plus a publication marker id >= 1.
func parseAuditRetentionAnchorV4P(parts []string) (storedRetentionAnchor, bool) {
	pub, err := strconv.ParseUint(parts[9], 10, 32)
	if err != nil || pub == 0 {
		return storedRetentionAnchor{}, false
	}
	brk := parts[6:9]
	noBreak := brk[0] == "0" && brk[1] == "" && brk[2] == "0"
	if noBreak {
		// A placeholder break, only so the v4 parser checks the other fields.
		brk = []string{"1", "link", "1"}
	}
	v4 := append(append(append([]string{}, parts[:6]...), brk...), parts[10], parts[11])
	a, ok := parseAuditRetentionAnchorV4(v4)
	if !ok {
		return storedRetentionAnchor{}, false
	}
	a.layout, a.pubSince = "v4p", uint(pub)
	if noBreak {
		a.brk = nil
	}
	return a, true
}

// expectedRetentionAnchorSig recomputes the signature a's own layout calls
// for, under a's stored key_version.
func (c *KeyorixCore) expectedRetentionAnchorSig(a storedRetentionAnchor) string {
	switch a.layout {
	case "v1":
		return c.signRetentionAnchorWithVersion(a.rowID, a.prevHash, a.entryHash, a.keyVersion)
	case "v3":
		return c.signRetentionAnchorV3WithVersion(a.deployment, a.rowID, a.prevHash, a.entryHash, a.purged, a.keyVersion)
	case "v4":
		return c.signRetentionAnchorV4WithVersion(a.deployment, a.rowID, a.prevHash, a.entryHash, a.purged, *a.brk, a.keyVersion)
	case "v4p":
		return c.signRetentionAnchorV4PWithVersion(a.deployment, a.rowID, a.prevHash, a.entryHash, a.purged, purgedBreakOrNone(a.brk), a.pubSince, a.keyVersion)
	}
	return c.signRetentionAnchorV2WithVersion(a.rowID, a.prevHash, a.entryHash, a.purged, a.keyVersion)
}

// persistAuditRetentionAnchor signs and stores a fresh retention anchor for the
// given new-earliest-surviving row. Called by PurgeAuditLogs INSIDE the same
// transaction as the delete (via tx, the transaction-scoped storage.Storage)
// whenever DeleteAuditLogsBefore reports the purge reached into the chained
// (post-ADR-029) region — see its doc comment. A no-op (logged, not fatal) when
// no signing key is configured: without a key, no marker could be authenticated
// anyway (see AuditCheckpointsAvailable), so writing an unsigned one would only
// create a plain, DB-forgeable marker — worse than no marker at all.
//
// purged is the CUMULATIVE chained-events count to sign into the anchor (the
// caller adds this purge's count to the previous authenticated anchor's).
// brk, when non-nil, is the purged break to sign in (#5926): the anchor is
// then written in the v4 layout. pubSince, when not 0, is the id of the
// publication marker event (D2): the anchor is then written in the v4p
// layout, with or without a break.
func (c *KeyorixCore) persistAuditRetentionAnchor(ctx context.Context, tx storage.Storage, rowID uint, prevHash, entryHash string, purged int64, brk *storage.AuditPurgedBreak, pubSince uint) error {
	if !c.AuditCheckpointsAvailable() {
		log.Printf("audit retention: purge reached into the chained region but no checkpoint signing key is configured — no retention anchor is written, so the audit chain will not verify past this purge; a later purge does not re-anchor it but records a purged chain break (#5926), which only a segment restart (ADR-134) clears")
		return nil
	}
	return tx.SetSystemMetadata(ctx, auditRetentionAnchorKey, c.signedAuditRetentionAnchorValue(rowID, prevHash, entryHash, purged, brk, pubSince))
}

// signedAuditRetentionAnchorValue is the stored form of a retention anchor
// signed under the current key and seal binding (v4p with pubSince, else v4
// with brk, else v3 when bound, else v2). The caller has checked
// AuditCheckpointsAvailable.
func (c *KeyorixCore) signedAuditRetentionAnchorValue(rowID uint, prevHash, entryHash string, purged int64, brk *storage.AuditPurgedBreak, pubSince uint) string {
	return c.signedAuditRetentionAnchorValueUnder(c.sealBinding().DeploymentID, rowID, prevHash, entryHash, purged, brk, pubSince)
}

// signedAuditRetentionAnchorValueUnder is signedAuditRetentionAnchorValue
// naming deployment dep ("" for unbound) instead of this process's id.
func (c *KeyorixCore) signedAuditRetentionAnchorValueUnder(dep string, rowID uint, prevHash, entryHash string, purged int64, brk *storage.AuditPurgedBreak, pubSince uint) string {
	if pubSince != 0 {
		b := purgedBreakOrNone(brk)
		sig := c.signRetentionAnchorV4PWithVersion(dep, rowID, prevHash, entryHash, purged, b, pubSince, c.auditCkptKeyVersion)
		return auditRetentionAnchorValueV4P(dep, rowID, prevHash, entryHash, purged, b, pubSince, c.auditCkptKeyVersion, sig)
	}
	if brk != nil {
		sig := c.signRetentionAnchorV4WithVersion(dep, rowID, prevHash, entryHash, purged, *brk, c.auditCkptKeyVersion)
		return auditRetentionAnchorValueV4(dep, rowID, prevHash, entryHash, purged, *brk, c.auditCkptKeyVersion, sig)
	}
	if dep != "" {
		sig := c.signRetentionAnchorV3WithVersion(dep, rowID, prevHash, entryHash, purged, c.auditCkptKeyVersion)
		return auditRetentionAnchorValueV3(dep, rowID, prevHash, entryHash, purged, c.auditCkptKeyVersion, sig)
	}
	sig := c.signRetentionAnchorV2(rowID, prevHash, entryHash, purged)
	return auditRetentionAnchorValueV2(rowID, prevHash, entryHash, purged, c.auditCkptKeyVersion, sig)
}

// loadAuditRetentionAnchor reads and authenticates the current retention
// anchor, returning nil when none exists, it fails to parse, or its signature
// does not verify — either genuine tampering, or a stale anchor left by a
// signing-key rotation (a KEK-provider migration; we hold only the CURRENT key,
// so an anchor signed under a superseded one can never be re-verified here).
// Either way it is safest to ignore an unverifiable anchor rather than trust
// it: the walk then requires genesis and correctly reports the trail broken —
// never silently treats an unauthenticated value as a valid seed point. A
// later purge does not re-anchor such a trail: its walk from genesis breaks
// at the first surviving row's link, so it signs a purged break (#5926) that
// only a segment restart (ADR-134) clears. Only a genuine storage
// failure reading it is returned as an error.
//
// The returned anchor's PurgedEvents is the authenticated cumulative purged
// count (0 for a v1 anchor). An ignored anchor contributes no purged count, so
// an unverifiable value can only make the checkpoint checks stricter.
func (c *KeyorixCore) loadAuditRetentionAnchor(ctx context.Context) (*storage.AuditChainAnchor, error) {
	return c.loadAuditRetentionAnchorFrom(ctx, c.storage)
}

// loadAuditRetentionAnchorFrom is loadAuditRetentionAnchor reading through st
// (the transaction-scoped storage inside PurgeAuditLogs).
func (c *KeyorixCore) loadAuditRetentionAnchorFrom(ctx context.Context, st storage.Storage) (*storage.AuditChainAnchor, error) {
	if !c.AuditCheckpointsAvailable() {
		return nil, nil
	}
	val, ok, err := st.GetSystemMetadata(ctx, auditRetentionAnchorKey)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	a, parsed := parseAuditRetentionAnchor(val)
	if !parsed {
		log.Printf("audit retention anchor is malformed — ignoring it")
		return nil, nil
	}
	if !hmac.Equal([]byte(c.expectedRetentionAnchorSig(a)), []byte(a.sig)) {
		if a.keyVersion == c.auditCkptKeyVersion {
			log.Printf("audit retention anchor fails its signature under the current key version %q — ignoring it (the marker was tampered with; chain verification requires genesis and reports broken; a later retention purge records that as a purged chain break (#5926), which only a segment restart (ADR-134) clears)", a.keyVersion)
		} else {
			log.Printf("audit retention anchor is signed under a superseded key version %q — ignoring it (a KEK-provider migration likely occurred; chain verification requires genesis and reports broken, and a later retention purge records that as a purged chain break (#5926), which only a segment restart (ADR-134) clears)", a.keyVersion)
		}
		return nil, nil
	}
	if dep := c.sealBinding().DeploymentID; a.deployment != dep {
		// Signed with this key, but for another deployment (or this one
		// before or after binding): never a seed point here.
		log.Printf("SECURITY: audit retention anchor is bound to deployment %q, this server to %q — ignoring it (an anchor of another deployment that shares the key files)",
			fingerprintOrNone(a.deployment), fingerprintOrNone(dep))
		return nil, nil
	}
	return &storage.AuditChainAnchor{RowID: a.rowID, PrevHash: a.prevHash, EntryHash: a.entryHash, PurgedEvents: a.purged, PurgedBreak: a.brk, PublicationSince: a.pubSince}, nil
}

// purgedBreakOrNone is *brk, or the zero break (0, "", 0) a v4p anchor
// without one signs.
func purgedBreakOrNone(brk *storage.AuditPurgedBreak) storage.AuditPurgedBreak {
	if brk == nil {
		return storage.AuditPurgedBreak{}
	}
	return *brk
}

// anchorPublicationSince returns an authenticated anchor's publication
// marker id, or 0 when there is no (authenticated) anchor or it carries none.
func anchorPublicationSince(a *storage.AuditChainAnchor) uint {
	if a == nil {
		return 0
	}
	return a.PublicationSince
}

// anchorPurgedEvents returns an authenticated anchor's cumulative purged count,
// or 0 when there is no (authenticated) anchor.
func anchorPurgedEvents(a *storage.AuditChainAnchor) int64 {
	if a == nil {
		return 0
	}
	return a.PurgedEvents
}
