package http

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
)

// authFSMSnapshotPath is the committed baseline of the learned auth machine.
// Update procedure: docs/fuzzing/auth-fsm-diff.md (scripts/fuzz/auth-fsm-diff.sh).
const authFSMSnapshotPath = "testdata/auth_fsm_snapshot.json"

// authFSMProbes is what each output of the SUL records (fsmClient.step): a
// change here changes every output, so it is part of the snapshot and a
// baseline with other probes is not compared.
var authFSMProbes = []string{
	"status class of the input's own request (2xx, 4xx, 5xx)",
	"principal from GET /api/v1/auth/profile with the session cookie (anon, restricted, throttled, admin, imp-bob, +setup)",
	"+stash when the admin session cookie is held during impersonation",
	"use-pat: status class and principal of GET /api/v1/auth/profile with the held token",
}

func readAuthFSMBaseline(t *testing.T) *mealy.Snapshot {
	t.Helper()
	raw, err := os.ReadFile(authFSMSnapshotPath)
	if err != nil {
		t.Fatalf("baseline: %v (create it: scripts/fuzz/auth-fsm-diff.sh --update)", err)
	}
	s, err := mealy.ParseSnapshot(raw)
	if err != nil {
		t.Fatalf("baseline %s: %v", authFSMSnapshotPath, err)
	}
	return s
}

// TestAuthFSM_SnapshotBaselineMatchesHarness runs in every CI pass: the
// committed baseline parses, its hash matches its content and it was learned
// over this harness's alphabet and probes, so the on-demand relearn below
// compares like with like. It does not relearn (that takes minutes).
func TestAuthFSM_SnapshotBaselineMatchesHarness(t *testing.T) {
	s := readAuthFSMBaseline(t)
	if !slices.Equal(s.Alphabet, authFSMInputs) {
		t.Fatalf("baseline alphabet %v, harness %v: relearn and replace the baseline", s.Alphabet, authFSMInputs)
	}
	if !slices.Equal(s.Probes, authFSMProbes) {
		t.Fatalf("baseline probes differ from the harness: relearn and replace the baseline")
	}
}

// TestAuthFSM_SnapshotUpToDate relearns the auth machine and fails with the
// diff when it differs from the committed baseline. On demand
// (KEYORIX_AUTH_FSM_LEARN=1, minutes). KEYORIX_AUTH_FSM_SNAPSHOT_OUT names
// where the new snapshot is written (default: the test's temp dir, logged),
// with the diff next to it (.diff); KEYORIX_AUTH_FSM_COMMIT is recorded in it.
// An incomplete learn (budget or cap hit) is a failure, not a diff: a
// truncated machine would show changes the system did not make.
func TestAuthFSM_SnapshotUpToDate(t *testing.T) {
	if os.Getenv("KEYORIX_AUTH_FSM_LEARN") != "1" {
		t.Skip("KEYORIX_AUTH_FSM_LEARN=1 not set: relearning takes minutes (docs/fuzzing/auth-fsm-diff.md)")
	}
	res, seed, maxQ := learnAuthFSM(t)
	if !res.Complete {
		var st strings.Builder
		_ = mealy.WriteStats(&st, res.Stats)
		t.Fatalf("learn incomplete (%s, seed %d, max queries %d): not comparable with the baseline.\n"+
			"Queries below the maximum mean the 10-minute cap stopped it: rerun on an idle machine; "+
			"otherwise raise KEYORIX_AUTH_FSM_MAX_QUERIES.\n%s", res.StopReason, seed, maxQ, st.String())
	}
	cur, err := mealy.NewSnapshot(res.Hypothesis, authFSMProbes, os.Getenv("KEYORIX_AUTH_FSM_COMMIT"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cur.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out := os.Getenv("KEYORIX_AUTH_FSM_SNAPSHOT_OUT")
	if out == "" {
		out = filepath.Join(t.TempDir(), "auth_fsm_snapshot.json")
	}
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var st strings.Builder
	_ = mealy.WriteStats(&st, res.Stats)
	t.Logf("snapshot: %s (%d states, hash %.12s)\n%s", out, len(cur.States), cur.Hash, st.String())
	base := readAuthFSMBaseline(t)
	text := authFSMSnapshotDiff(t, base, cur)
	if err := os.WriteFile(out+".diff", []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if base.Hash != cur.Hash {
		t.Fatalf("learned auth machine differs from %s (review, then update: docs/fuzzing/auth-fsm-diff.md):\n%s", authFSMSnapshotPath, text)
	}
}

// TestAuthFSM_SnapshotCompare prints the diff of two snapshot files
// (KEYORIX_AUTH_FSM_SNAPSHOT_OLD, KEYORIX_AUTH_FSM_SNAPSHOT_NEW; OLD defaults
// to the committed baseline) and fails when they differ. No learning.
func TestAuthFSM_SnapshotCompare(t *testing.T) {
	newPath := os.Getenv("KEYORIX_AUTH_FSM_SNAPSHOT_NEW")
	if newPath == "" {
		t.Skip("KEYORIX_AUTH_FSM_SNAPSHOT_NEW not set: compares two snapshot files on demand")
	}
	load := func(p string) *mealy.Snapshot {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s, err := mealy.ParseSnapshot(raw)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return s
	}
	base := readAuthFSMBaseline(t)
	if p := os.Getenv("KEYORIX_AUTH_FSM_SNAPSHOT_OLD"); p != "" {
		base = load(p)
	}
	cur := load(newPath)
	text := authFSMSnapshotDiff(t, base, cur)
	if base.Hash != cur.Hash {
		t.Fatalf("snapshots differ:\n%s", text)
	}
	t.Log(text)
}

func authFSMSnapshotDiff(t *testing.T, base, cur *mealy.Snapshot) string {
	t.Helper()
	changes, err := mealy.DiffSnapshots(base, cur, authFSMClassify)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := mealy.WriteSnapshotDiff(&b, base, cur, changes); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
