package auditverify

// Tests added for MUTATION-SURVIVORS-1: each one kills a gremlins mutant of
// anchor_publish.go, anchor_dir_verify.go or deployment.go (code added after
// the 2026-12-08 measurement) that no test failed on. The mutant each test
// kills is named in its comment as <TYPE> <file>:<line>:<col> of the run on
// origin/main 7beb3c6c3.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func survivorAnchorBundle() *ExternalAnchorBundle {
	return &ExternalAnchorBundle{
		ChainedEvents: 3,
		HeadID:        3,
		HeadHash:      strings.Repeat("ab", 32),
		KeyVersion:    "v1",
		Signature:     strings.Repeat("0123456789abcdef", 4),
	}
}

// A 12-character hex signature is enough to name the file; 11 is not.
// Kills CONDITIONALS_BOUNDARY anchor_publish.go:33:14 (`< 12` -> `<= 12`).
func TestAnchorFileName_TwelveHexCharactersAreEnough(t *testing.T) {
	b := survivorAnchorBundle()
	b.Signature = "0123456789AB"
	name, err := AnchorFileName(b)
	require.NoError(t, err)
	require.Equal(t, "anchor-3-3-0123456789ab.json", name)

	b.Signature = "0123456789a"
	_, err = AnchorFileName(b)
	require.ErrorContains(t, err, "too short")
}

// Replicas that publish the same checkpoint at the same moment all succeed:
// the one whose link loses the race finds identical bytes under the name.
// Covers the EEXIST path after os.Link (anchor_publish.go:100-103), which the
// 2026-12-18 run reported NOT COVERED. The race is not forced, so the test
// repeats it; with the original code every round passes, whatever the
// interleaving.
func TestPublishAnchorFile_ConcurrentIdenticalPublishersAllSucceed(t *testing.T) {
	b := survivorAnchorBundle()
	const rounds, publishers = 40, 8
	for range rounds {
		dir := t.TempDir()
		start := make(chan struct{})
		errs := make([]error, publishers)
		var wg sync.WaitGroup
		for i := range publishers {
			wg.Go(func() {
				<-start
				_, errs[i] = PublishAnchorFile(dir, b)
			})
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			require.NoError(t, err, "publisher %d", i)
		}
	}
}

// Publishers racing with different bytes under one name (same count, head and
// signature prefix): exactly one wins, every other one gets an error, and the
// file holds the winner's bytes. A failed link never reports success. With
// CONDITIONALS_NEGATION anchor_publish.go:99:40 (`err != nil` -> `err == nil`)
// a publisher whose link lost the race goes on to the directory sync and
// returns nil; TestPublishAnchorFile_DirectorySyncFailureIsReported kills the
// same mutant deterministically.
func TestPublishAnchorFile_ConflictingPublishersExactlyOneWins(t *testing.T) {
	const rounds, publishers = 40, 8
	for range rounds {
		dir := t.TempDir()
		bundles := make([]*ExternalAnchorBundle, publishers)
		for i := range bundles {
			bundles[i] = survivorAnchorBundle()
			bundles[i].AnchorProvider = fmt.Sprintf("replica-%d", i)
		}
		start := make(chan struct{})
		errs := make([]error, publishers)
		var wg sync.WaitGroup
		for i := range publishers {
			wg.Go(func() {
				<-start
				_, errs[i] = PublishAnchorFile(dir, bundles[i])
			})
		}
		close(start)
		wg.Wait()
		winner := -1
		for i, err := range errs {
			if err == nil {
				require.Equal(t, -1, winner, "publishers %d and %d both report success", winner, i)
				winner = i
			}
		}
		require.NotEqual(t, -1, winner, "no publisher succeeded: %v", errs)
		name, err := AnchorFileName(bundles[winner])
		require.NoError(t, err)
		got, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		want, err := MarshalAnchorBundle(bundles[winner])
		require.NoError(t, err)
		require.Equal(t, string(want), string(got))
	}
}

// A file under the anchor's name that holds the anchor's bytes plus one more
// byte, MaxAnchorFileBytes in all, is not this anchor: refused as other
// content and left as it is. Kills CONDITIONALS_BOUNDARY anchor_publish.go:120:41
// (`Size() > Max` -> `>=` refuses it as "not this checkpoint's anchor file")
// and ARITHMETIC_BASE anchor_publish.go:125:69 (reading Max-1 bytes compares
// only the prefix, which equals the anchor, and reports it as already
// published).
func TestPublishAnchorFile_AnchorPlusOneByteAtTheCapIsOtherContent(t *testing.T) {
	b := survivorAnchorBundle()
	b.AnchorProvider = "p"
	short, err := MarshalAnchorBundle(b)
	require.NoError(t, err)
	b.AnchorProvider = strings.Repeat("p", 1+MaxAnchorFileBytes-1-len(short))
	data, err := MarshalAnchorBundle(b)
	require.NoError(t, err)
	require.Len(t, data, MaxAnchorFileBytes-1, "test premise: the anchor is one byte under the cap")

	dir := t.TempDir()
	name, err := AnchorFileName(b)
	require.NoError(t, err)
	planted := append(append([]byte{}, data...), '\n')
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), planted, 0o600))

	_, err = PublishAnchorFile(dir, b)
	require.ErrorContains(t, err, "exists with other content")
	got, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	require.Equal(t, planted, got, "the file is left as it is")
}

// When the directory cannot be opened for the sync, the publish reports that
// error: the entry is not known to be durable. Kills CONDITIONALS_NEGATION
// anchor_publish.go:99:40 (a successful link returns before the sync),
// anchor_publish.go:138:18 (skips the sync and returns nil off Windows) and
// anchor_publish.go:142:9 (goes on with a nil directory and returns
// os.ErrInvalid instead of the open error).
func TestPublishAnchorFile_DirectorySyncFailureIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no directory sync on Windows (syncDir returns nil there)")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 0300 directory, so open cannot fail")
	}
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o300)) // write and search, no read: create and link work, open(dir) fails
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, err := PublishAnchorFile(dir, survivorAnchorBundle())
	require.Error(t, err)
	require.True(t, errors.Is(err, fs.ErrPermission), "want the open error, got %v", err)
}

// More seals or a higher certified count wins over a higher head id. Kills
// CONDITIONALS_NEGATION anchor_dir_verify.go:115 (`o != 0` -> `o == 0`, which
// orders unequal anchors by head id alone).
func TestAnchorDirNewer_HighWaterOrderBeforeHeadID(t *testing.T) {
	more := &ExternalAnchorBundle{ChainedEvents: 10, HeadID: 5}
	fewer := &ExternalAnchorBundle{ChainedEvents: 5, HeadID: 9}
	require.True(t, anchorDirNewer(more, 0, fewer, 0))
	require.False(t, anchorDirNewer(fewer, 0, more, 0))
	require.True(t, anchorDirNewer(fewer, 1, more, 0), "a seal more wins over a higher count")
	require.False(t, anchorDirNewer(&ExternalAnchorBundle{ChainedEvents: 5, HeadID: 9}, 0, fewer, 0), "equal is not newer")
}

// A deployment id of exactly 64 bytes is valid; 65 is not. Kills
// CONDITIONALS_BOUNDARY deployment.go:33:25 (`len > 64` -> `>= 64`).
func TestValidDeploymentID_SixtyFourBytesIsTheMaximum(t *testing.T) {
	require.True(t, ValidDeploymentID(strings.Repeat("a", deploymentIDMaxLen)))
	require.False(t, ValidDeploymentID(strings.Repeat("a", deploymentIDMaxLen+1)))
}

// The message names the marker event while the marker binds the trail, and
// the retention anchor once a purge removed it. Kills CONDITIONALS_NEGATION
// deployment.go:143:31.
func TestBindingSource_NamesWhatBindsTheTrail(t *testing.T) {
	require.Equal(t, "marker audit event #7", bindingSource(&Result{deploymentMarkerID: 7}))
	require.Equal(t, "the signed retention anchor, after a purge removed the marker", bindingSource(&Result{}))
}

// highWaterHeadBound: a mark is a signed trace only when its head row is in
// the chain with the hash it signs, or lies below the authenticated retention
// anchor (purged). Kills CONDITIONALS_NEGATION verify.go:877:17 (`HeadID == 0`)
// and :881:9 (`err != nil`), which make every real mark unbound, and the
// negation and boundary mutants of verify.go:887 (`anchor != 0` and
// `HeadID < anchor`), which move the purged-head exception.
func TestHighWaterHeadBound_HeadInChainOrPurgedBelowAnchor(t *testing.T) {
	rows := survivorRows(5)
	db, _ := survivorDB(t, rows[2:]...) // ids 3..5 remain; 1 and 2 are gone
	ctx := t.Context()
	bound := func(mark *Checkpoint, anchorRowID uint64) bool {
		t.Helper()
		ok, err := highWaterHeadBound(ctx, db, mark, &Result{retentionAnchorRowID: anchorRowID})
		require.NoError(t, err)
		return ok
	}
	require.False(t, bound(&Checkpoint{HeadID: 0}, 3), "a mark without a head is only a count")
	require.True(t, bound(&Checkpoint{HeadID: 4, HeadHash: rows[3].EntryHash}, 0), "head in the chain with its hash")
	require.False(t, bound(&Checkpoint{HeadID: 4, HeadHash: rows[2].EntryHash}, 0), "head rewritten")
	require.False(t, bound(&Checkpoint{HeadID: 2, HeadHash: rows[1].EntryHash}, 0), "head missing, no retention anchor")
	require.True(t, bound(&Checkpoint{HeadID: 2, HeadHash: rows[1].EntryHash}, 3), "head purged below the anchor's first row")
	require.False(t, bound(&Checkpoint{HeadID: 6}, 6), "a missing head at the anchor's own row was not purged")
	require.False(t, bound(&Checkpoint{HeadID: 7}, 6), "a missing head above the anchor was not purged")
}

// checkWitness: a witness head below the authenticated retention anchor was
// purged, not lost; a missing head at or above it is a rollback. Kills
// CONDITIONALS_NEGATION witness_check.go:81:44 (`anchor != 0`) and the
// negation and boundary mutants of witness_check.go:81:61 (`HeadID < anchor`).
func TestCheckWitness_PurgedHeadOnlyBelowTheRetentionAnchor(t *testing.T) {
	rows := survivorRows(5)
	db, path := survivorDB(t, rows[2:]...) // ids 3..5 remain
	check := func(head uint64, anchorRowID uint64) *Result {
		t.Helper()
		w := &Checkpoint{ChainedEvents: int64(head), HeadID: head, HeadHash: strings.Repeat("0", 64), KeyVersion: "v1"} //nolint:gosec // small test id
		wpath := filepath.Join(filepath.Dir(path), fmt.Sprintf("witness-%d-%d", head, anchorRowID))
		require.NoError(t, ReplaceWitness(wpath, EncodeHighWater(w, SignCheckpoint(w, survivorKey))))
		r := &Result{Verdict: VerdictValid, ChainedEvents: 3, PurgedEvents: 2, retentionAnchorRowID: anchorRowID}
		require.NoError(t, checkWitness(t.Context(), db, Options{CheckpointKey: survivorKey, WitnessPath: wpath}, r))
		return r
	}
	r := check(2, 3)
	require.Equal(t, VerdictValid, r.Verdict, "head #2 is below the anchor's first row #3: purged: %s", r.Reason)
	r = check(2, 0)
	require.Equal(t, VerdictBroken, r.Verdict, "no retention anchor: head #2 is missing")
	require.Contains(t, r.Reason, "is missing")
	r = check(1, 1)
	require.Equal(t, VerdictBroken, r.Verdict, "head #1 at the anchor's own row is missing, not purged")
	require.Contains(t, r.Reason, "is missing")
}

// The no-signed-trace reason counts chained and legacy events. Kills
// ARITHMETIC_BASE verify.go:928:23 (`+` -> `-`).
func TestCheckSignedTrace_ReasonCountsLegacyEvents(t *testing.T) {
	r := &Result{Verdict: VerdictValid, ChainedEvents: 3, UnchainedLegacyEvents: 2}
	checkSignedTrace(Options{CheckpointKey: survivorKey}, r, false)
	require.Equal(t, VerdictIndeterminate, r.Verdict)
	require.Equal(t, ReasonCodeNoSignedTrace, r.ReasonCode)
	require.Contains(t, r.Reason, "authenticates the 5 audit event(s)")
}
