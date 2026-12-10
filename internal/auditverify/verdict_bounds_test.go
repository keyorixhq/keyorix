package auditverify

// MUTANT-FLOORS-DEC-1: verdict-bearing edges of verify.go, verifystate.go,
// anchor_bundle.go and backup_manifest_key.go that gremlins mutants left unchanged.
// Fixtures are synthetic SQLite files built with this package's own hash and
// seal formats (no core, no storage).

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify/anchorbundle"
)

// --- a sealed gap, written by hand --------------------------------------------

// sealLine encodes one signed audit_seals record the way internal/core writes it.
func sealLine(t *testing.T, s *Seal, kid string, key []byte) (line, digest string) {
	t.Helper()
	payload, err := json.Marshal(s)
	require.NoError(t, err)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(auditSealDomain + kid + "\x00"))
	mac.Write(payload)
	sum := sha256.Sum256(payload)
	return "aseal-v1\x1f" + base64.RawURLEncoding.EncodeToString(payload) + "\x1f" + kid + "\x1f" + hex.EncodeToString(mac.Sum(nil)),
		hex.EncodeToString(sum[:])
}

type gapFixture struct {
	rows    []*AuditEventRow // ids 1..5, then the seal event (id 6) when withEvent
	seal    *Seal
	sealRow string
}

// newGapFixture chains rows 1..5 (and a seal event #6 when withEvent) and signs a seal
// accepting the loss of row 3: rows 2 and 4 are the surviving neighbours.
func newGapFixture(t *testing.T, withEvent bool, mutate func(*Seal)) *gapFixture {
	t.Helper()
	rows := survivorRows(5)
	seal := &Seal{
		V: 1, Seq: 1, At: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC), Operator: "ops", Reason: "INC-1",
		Gaps:       []SealGap{{LastGoodID: 2, LastGoodHash: rows[1].EntryHash, ResumeID: 4, ResumeHash: rows[3].EntryHash}},
		After:      SealCount{Events: 4, HeadID: 5, HeadHash: rows[4].EntryHash},
		LostEvents: 1,
	}
	if mutate != nil {
		mutate(seal)
	}
	line, digest := sealLine(t, seal, "v1", survivorKey)
	if withEvent {
		e := &AuditEventRow{
			ID: 6, EventType: auditSealEvent, Description: "audit loss accepted (record " + digest + ")",
			EventTime: rows[4].EventTime.Add(time.Second), ActorType: "user", PrevHash: rows[4].EntryHash,
		}
		e.EntryHash = ComputeEntryHash(e, e.PrevHash)
		rows = append(rows, e)
	}
	return &gapFixture{rows: rows, seal: seal, sealRow: line}
}

// db opens a database holding the rows except those named in drop, and the seal row.
func (f *gapFixture) db(t *testing.T, drop ...uint64) *DB {
	t.Helper()
	db, _ := f.dbAt(t, drop...)
	return db
}

func (f *gapFixture) dbAt(t *testing.T, drop ...uint64) (*DB, string) {
	t.Helper()
	var keep []*AuditEventRow
	for _, r := range f.rows {
		skip := false
		for _, d := range drop {
			skip = skip || r.ID == d
		}
		if !skip {
			keep = append(keep, r)
		}
	}
	db, path := survivorDB(t, keep...)
	survivorSetMetadata(t, path, auditSealsKey, f.sealRow)
	return db, path
}

// survivorSignedState writes the signed verification state row a server with
// the key saves on a tick, pinning head: the signed trace the no-signed-trace
// rule asks for (SEC-1). Only a pinned head that still matches counts (an
// unpinned row certifies no row, REVFIX-5381-1 F2).
func survivorSignedState(t *testing.T, path string, head *AuditEventRow) {
	t.Helper()
	payload := fmt.Appendf(nil, `{"audit_head":%d,"placed":true,"pin":{"head_id":%d,"head_hash":%q}}`,
		head.ID, head.ID, head.EntryHash)
	mac := hmac.New(sha256.New, survivorKey)
	mac.Write([]byte(auditVerifyStateDomain))
	mac.Write(payload)
	survivorSetMetadata(t, path, auditVerifyStateKey,
		"avs-v1\x1f"+base64.RawURLEncoding.EncodeToString(payload)+"\x1f"+hex.EncodeToString(mac.Sum(nil)))
}

func TestVerify_SealedGapAcceptedLossIsSealed(t *testing.T) {
	f := newGapFixture(t, true, nil)
	db, path := f.dbAt(t, 3)
	survivorSignedState(t, path, f.rows[len(f.rows)-1])
	r := verifyWithKey(t, db, Options{CheckpointKey: survivorKey})
	require.Equal(t, VerdictSealed, r.Verdict, r.Reason)
	assert.True(t, r.Seal.Present)
	assert.True(t, r.Seal.Authenticated)
	assert.Equal(t, 1, r.Seal.Records)
}

// The seal records the hash of the last row before the gap: a seal naming another hash
// is not the seal for these rows, whatever the ids say.
func TestVerify_SealedGapWithWrongLastGoodHashIsBroken(t *testing.T) {
	f := newGapFixture(t, true, func(s *Seal) { s.Gaps[0].LastGoodHash = strings.Repeat("ab", 32) })
	r := verifyWithKey(t, f.db(t, 3), Options{CheckpointKey: survivorKey})
	require.Equal(t, VerdictBroken, r.Verdict)
	assert.Contains(t, r.Reason, "the rows around sealed gap #1")
}

// A seal accepting a gap whose resume row is itself gone is not satisfied by the
// rows after it.
func TestVerify_SealedGapResumeRowMissingIsBroken(t *testing.T) {
	f := newGapFixture(t, true, nil)
	r := verifyWithKey(t, f.db(t, 3, 4), Options{CheckpointKey: survivorKey})
	require.Equal(t, VerdictBroken, r.Verdict)
	assert.Contains(t, r.Reason, "the first surviving row after sealed gap #1")
}

// An authenticated seal with no in-chain event naming it is a replaced or unfinished
// acceptance, on a chain that otherwise walks clean.
func TestVerify_AuthenticatedSealWithoutItsEventIsBroken(t *testing.T) {
	f := newGapFixture(t, false, nil)
	r := verifyWithKey(t, f.db(t, 3), Options{CheckpointKey: survivorKey})
	require.Equal(t, VerdictBroken, r.Verdict, r.Reason)
	assert.Contains(t, r.Reason, "has no in-chain")
}

func TestVerify_SealStatusPresentOnlyWhenARecordOrProblemExists(t *testing.T) {
	rows := survivorRows(3)

	db, _ := survivorDB(t, rows...)
	r := verifyWithKey(t, db, Options{CheckpointKey: survivorKey})
	assert.False(t, r.Seal.Present, "no audit_seals row: nothing to report")
	assert.Equal(t, 0, r.Seal.Records)

	db, path := survivorDB(t, rows...)
	survivorSetMetadata(t, path, auditSealsKey, "not a seal record")
	r = verifyWithKey(t, db, Options{CheckpointKey: survivorKey})
	assert.True(t, r.Seal.Present, "an unreadable record is reported, not hidden")
	assert.Equal(t, 0, r.Seal.Records)
	assert.Equal(t, VerdictBroken, r.Verdict)
	assert.Contains(t, r.Reason, "cannot be trusted")
}

// --- the signed checkpoint's head and the retention anchor ---------------------

// A checkpoint head the retention anchor says a purge removed is not missing; one at the
// anchor's own row id (the first row that survived) must still be there.
func TestEnforceCheckpoint_PurgedHeadBoundary(t *testing.T) {
	rows := survivorRows(3)
	for _, tc := range []struct {
		name      string
		headID    uint64
		anchorRow uint64
		broken    bool
	}{
		{"head below the anchor's first surviving row: purged", 98, 99, false},
		{"head at the anchor's first surviving row: must exist", 99, 99, true},
		{"head above the anchor's first surviving row: must exist", 100, 99, true},
		{"no authenticated anchor", 98, 0, true},
	} {
		cp := survivorCheckpoint(rows, survivorKey)
		cp.HeadID = tc.headID
		cp.Signature = SignCheckpoint(cp, survivorKey)
		db, path := survivorDB(t, rows...)
		survivorInsertCheckpoint(t, path, cp, nil)
		survivorSetMetadata(t, path, auditHighWaterKey, EncodeHighWater(cp, SignCheckpoint(cp, survivorKey)))
		res := &Result{Verdict: VerdictValid, ChainedEvents: 3, retentionAnchorRowID: tc.anchorRow}
		require.NoError(t, enforceCheckpoint(context.Background(), db, Options{CheckpointKey: survivorKey}, res))
		assert.Equal(t, tc.broken, res.Verdict == VerdictBroken, "%s: %s", tc.name, res.Reason)
	}
}

// --- the verification state row -------------------------------------------------

func TestCheckVerifyState_DiscontinuityOlderThanTheSavedRow(t *testing.T) {
	payload := []byte(`{"audit_head":2,"placed":true}`)
	mac := hmac.New(sha256.New, survivorKey)
	mac.Write([]byte(auditVerifyStateDomain))
	mac.Write(payload)
	row := "avs-v1\x1f" + base64.RawURLEncoding.EncodeToString(payload) + "\x1f" + hex.EncodeToString(mac.Sum(nil))
	for _, tc := range []struct {
		discontinuity uint64
		broken        bool
	}{
		{0, false}, {1, false}, {2, false}, // at the saved head: the row already knows it
		{3, true}, // a discontinuity newer than the saved row: the row was put back
	} {
		db, path := survivorDB(t, survivorRows(3)...)
		survivorSetMetadata(t, path, auditVerifyStateKey, row)
		res := &Result{Verdict: VerdictValid, discontinuityEventID: tc.discontinuity}
		require.NoError(t, checkVerifyState(context.Background(), db, Options{CheckpointKey: survivorKey}, res))
		assert.Equal(t, tc.broken, res.Verdict == VerdictBroken, "discontinuity #%d: %s", tc.discontinuity, res.Reason)
	}
}

// --- a pre-seal anchor ------------------------------------------------------------

func TestCrossCheckPreSealAnchor_HeadRowMustMatch(t *testing.T) {
	rows := survivorRows(3)
	seal := &Seal{Seq: 1, Before: &SealCount{Events: 10}}
	for _, tc := range []struct {
		name   string
		bundle anchorbundle.ExternalAnchorBundle
		broken bool
	}{
		{"head hash matches", anchorbundle.ExternalAnchorBundle{ChainedEvents: 2, HeadID: 2, HeadHash: rows[1].EntryHash}, false},
		{"head hash differs", anchorbundle.ExternalAnchorBundle{ChainedEvents: 2, HeadID: 2, HeadHash: strings.Repeat("ef", 32)}, true},
		{"no head recorded", anchorbundle.ExternalAnchorBundle{ChainedEvents: 2}, false},
	} {
		db, _ := survivorDB(t, rows...)
		res := &Result{Verdict: VerdictValid, sealRecs: []*Seal{seal}}
		b := tc.bundle
		require.NoError(t, crossCheckPreSealAnchor(context.Background(), db, res, &b, 0))
		assert.Equal(t, tc.broken, res.Verdict == VerdictBroken, "%s: %s", tc.name, res.Reason)
	}
}

// --- what a run does not prove -----------------------------------------------------

func TestBuildNotProven_SealedLossCount(t *testing.T) {
	text := func(lost int64) string {
		res := &Result{Seal: SealStatus{Present: true, Authenticated: true, Seals: []SealSummary{{Seq: 1, LostEvents: lost, Operator: "ops", Reason: "INC"}}}}
		return strings.Join(buildNotProven(Options{}, res), "\n")
	}
	assert.Contains(t, text(0), "the 0 audit event(s)", "a measured loss of zero is still a measured number")
	assert.Contains(t, text(7), "the 7 audit event(s)")
	assert.Contains(t, text(-1), "the an unmeasured number of audit event(s)")
}

func TestBuildNotProven_NoCheckpointFoundNeedsAKey(t *testing.T) {
	const msg = "no signed checkpoint was found to authenticate"
	has := func(opts Options, res *Result) bool {
		return strings.Contains(strings.Join(buildNotProven(opts, res), "\n"), msg)
	}
	assert.False(t, has(Options{}, &Result{}), "without a key nothing could have authenticated a checkpoint: not a finding")
	assert.True(t, has(Options{CheckpointKey: survivorKey}, &Result{}))
	assert.False(t, has(Options{CheckpointKey: survivorKey}, &Result{Checkpoint: CheckpointStatus{Authenticated: true}}))
}

// --- the KEK length floor -----------------------------------------------------------

func TestCheckKEKLen_ExactlyTheMinimumIsAccepted(t *testing.T) {
	assert.NoError(t, CheckKEKLen("test", make([]byte, MinKEKLen)))
	err := CheckKEKLen("test", make([]byte, MinKEKLen-1))
	require.Error(t, err)
	assert.Contains(t, err.Error(), fmt.Sprintf("KEK is %d bytes", MinKEKLen-1))
	assert.NoError(t, CheckKEKLen("test", make([]byte, MinKEKLen+1)))
}

// A sanctioned purge that left the seal's resume row as the first surviving row: the
// retention anchor already authenticated that row's prev_hash, so the seal's own
// last-good neighbour (purged) is not looked for.
func TestVerify_SealedGapResumeRowIsTheFirstRowAfterASanctionedPurge(t *testing.T) {
	skipUnderFIPS140Only(t, "the fixture signs with the 32-byte test key; kept off the FIPS-only path like its neighbours")
	f := newGapFixture(t, true, nil)
	db, path := survivorDB(t, f.rows[3:]...) // rows 4, 5 and the seal event: 1..3 were purged
	head := f.rows[3]
	survivorSetMetadata(t, path, auditSealsKey, f.sealRow)
	sig := SignRetentionAnchorV2(head.ID, head.PrevHash, head.EntryHash, 3, "v1", survivorKey)
	survivorSetMetadata(t, path, auditRetentionAnchorKey,
		strings.Join([]string{"v2", "4", head.PrevHash, head.EntryHash, "3", "v1", sig}, "\x1f"))
	survivorSignedState(t, path, f.rows[len(f.rows)-1])

	r := verifyWithKey(t, db, Options{CheckpointKey: survivorKey})
	assert.Equal(t, VerdictSealed, r.Verdict, r.Reason)
	assert.True(t, r.RetentionGap.Sanctioned)
}

func TestReasonCodeNoSignedTrace_IsStable(t *testing.T) {
	assert.Equal(t, "no_signed_trace", ReasonCodeNoSignedTrace, "a machine-readable code; scripts match on it")
}
