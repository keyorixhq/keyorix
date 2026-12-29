package core

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// The CrossReplicaOps reset gates (FUZZ-DECAY-1), the counterpart of the G4
// ones in cross_replica_invariants_reset_gate_test.go: every input must give
// the same verdict and leave the same trace (row count and largest id of every
// table) in a world built from scratch and in one world reset by
// crResetIteration, run forwards and then in reverse. The goroutines of an
// input run one after another (crWorld.serial) so the outcome depends on the
// world and the input only.

func crGateCorpus() [][]byte {
	corpus := [][]byte{
		{2, 0, 0, 0, 1, 1, 1, 2, 0, 1, 4, 1, 0, 6, 0, 0, 8, 1, 0},
		{3, 14, 0, 0, 14, 1, 1, 14, 0, 0},
	}
	seeds := len(corpus)
	rng := rand.New(rand.NewSource(20261228))
	for range 8 {
		in := make([]byte, 1+3*12)
		rng.Read(in)
		corpus = append(corpus, in)
	}
	return thinGateCorpus(corpus, seeds)
}

// crGateRun runs one input in w in a subtest; the verdict is whether the
// subtest passed, the trace is the state the input left behind.
func crGateRun(t *testing.T, name string, w *crWorld, program []byte) string {
	t.Helper()
	w.serial = true
	ok := t.Run(name, func(t *testing.T) {
		runCrossReplicaIteration(t, w, decodeCRProgram(program))
	})
	return fmt.Sprintf("pass=%v || %s", ok, pgWorldTrace(t, w.db0))
}

func crGateFresh(t *testing.T, corpus [][]byte) []string {
	t.Helper()
	out := make([]string, len(corpus))
	for i, in := range corpus {
		// A subtest per world, so its cleanup stops its cores, closes its
		// pools and drops its schema before the next one is built.
		t.Run(fmt.Sprintf("fresh-%d", i), func(t *testing.T) {
			out[i] = crGateRun(t, "run", buildCrossReplicaWorld(t), in)
		})
	}
	return out
}

func crGateRestored(t *testing.T, w *crWorld, corpus [][]byte) (fwd, rev []string) {
	t.Helper()
	fwd = make([]string, len(corpus))
	rev = make([]string, len(corpus))
	for i, in := range corpus {
		fwd[i] = crGateRun(t, fmt.Sprintf("fwd-%d", i), w, in)
	}
	for i := len(corpus) - 1; i >= 0; i-- {
		rev[i] = crGateRun(t, fmt.Sprintf("rev-%d", i), w, corpus[i])
	}
	return fwd, rev
}

func TestCrossReplicaOpsResetEquivalentToFreshWorld(t *testing.T) {
	corpus := crGateCorpus()
	w := buildCrossReplicaWorld(t)
	if table := os.Getenv(crGatePlantEnv); table != "" {
		if !slices.Contains(w.snap.Tables(), table) {
			t.Fatalf("snapshot does not cover %s", table)
		}
		w.snap.LeaveOutForTest(table)
		corpus = corpus[:2]
	}
	fwd, rev := crGateRestored(t, w, corpus)
	fresh := crGateFresh(t, corpus)
	for name, got := range map[string][]string{"forwards": fwd, "reverse": rev} {
		for _, i := range resetGateDiffs(fresh, got) {
			t.Errorf("input %d (%x), restored world %s:\n fresh:    %s\n restored: %s", i, corpus[i], name, fresh[i], got[i])
		}
	}
	w.stopCores()
	if _, err := w.snap.Restore(); err != nil {
		t.Fatal(err)
	}
	if left, err := w.snap.Diff(); err != nil || len(left) > 0 {
		t.Fatalf("a restore must leave no table differing from the snapshot: %v %v", left, err)
	}
}

// crGatePlantEnv names a table the equivalence gate leaves out of the
// restore, and limits it to the two seed inputs; only the planted-leak test
// sets it, in a child run of this binary.
const crGatePlantEnv = "KEYORIX_RESET_GATE_PLANT"

// TestCrossReplicaOpsResetPlantedLeakTurnsGateRed reruns the equivalence gate
// in a child process with audit_events left out of the restore, the table that
// grew fastest (about 8 rows per input), and requires it to fail. A child,
// because the leak shows up as failed iterations (the next audit row reuses a
// left-behind id), and a failed subtest would fail this test too.
func TestCrossReplicaOpsResetPlantedLeakTurnsGateRed(t *testing.T) {
	if os.Getenv(crGatePlantEnv) != "" {
		t.Skip("child run")
	}
	crPgTestDSN(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrossReplicaOpsResetEquivalentToFreshWorld$", "-test.count=1", "-test.v") // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- re-runs this test binary itself with fixed arguments
	cmd.Env = append(os.Environ(), crGatePlantEnv+"=audit_events")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "--- FAIL: TestCrossReplicaOpsResetEquivalentToFreshWorld") {
		t.Fatalf("a restore that leaves audit_events behind went unnoticed by the equivalence gate (err=%v):\n%s", err, crGateTail(string(out), 40))
	}
}

func crGateTail(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
