package http

// fuzz_reset_failure_test.go -- a per-iteration reset that did not take effect
// must end the run as INVALID, never as an authorization finding.
//
// FuzzKeyorixHTTPAPISequence deletes the fuzz principals' grants before every
// input and compares each read with a model that starts empty. When that
// DELETE fails (a database going away) or removes nothing, the previous
// input's grant is still in the database while the model is empty, and a
// correct 200 is reported as "AUTHZ BYPASS".
//
// The scenarios below make the reset misbehave through a gorm callback and run
// two consecutive inputs against one world, exactly as the fuzz target does:
// the first grants principal 0 read on project A, the second reads project A as
// principal 0 with an empty model. Each scenario runs in a subprocess (the
// TestHelperProcess pattern), because the oracle reports through t.Fatalf and a
// failing subtest would fail the parent; the exit status and output are values
// to assert on instead.

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

const resetScenarioEnv = "KEYORIX_FUZZ_RESET_SCENARIO"

const (
	resetFaultOff   int32 = iota
	resetFaultError       // the reset statement returns an error and does not run
	resetFaultNoop        // the reset statement succeeds and removes nothing
)

// installUserRolesResetFault hooks the grant reset (DELETE FROM user_roles WHERE
// user_id IN ...) and returns the switch that makes it fail or do nothing. Other
// statements, including the single-user cleanup deletes, are never touched.
func installUserRolesResetFault(t testing.TB, db *gorm.DB) *atomic.Int32 {
	t.Helper()
	mode := new(atomic.Int32)
	const name = "fuzz_reset_check:user_roles_reset"
	err := db.Callback().Raw().Before("gorm:raw").Register(name, func(tx *gorm.DB) {
		m := mode.Load()
		if m == resetFaultOff || !strings.Contains(tx.Statement.SQL.String(), "DELETE FROM user_roles WHERE user_id IN") {
			return
		}
		switch m {
		case resetFaultError:
			_ = tx.AddError(errors.New("injected: connection to the database was lost"))
		case resetFaultNoop:
			tx.Statement.SQL.Reset()
			tx.Statement.SQL.WriteString("SELECT 1")
			tx.Statement.Vars = nil
		}
	})
	if err != nil {
		t.Fatalf("register reset fault: %v", err)
	}
	t.Cleanup(func() { _ = db.Callback().Raw().Remove(name) })
	return mode
}

// TestAPISeqResetScenario_Helper is not a real test: it is the subprocess body
// of TestAPISeqFailedResetEndsAsInvalidRun.
func TestAPISeqResetScenario_Helper(t *testing.T) {
	scenario := os.Getenv(resetScenarioEnv)
	if scenario == "" {
		t.Skip("only runs as a subprocess helper for TestAPISeqFailedResetEndsAsInvalidRun")
	}
	w := buildAPIFuzzWorldSQLite(t)
	t.Cleanup(i18n.ResetForTesting)
	mode := installUserRolesResetFault(t, w.db)

	// Input 1: grant principal 0 read on project A.
	runAPISeqIteration(t, w, []byte{0xFF, 3, 0, 0})

	switch scenario {
	case "reset-error":
		mode.Store(resetFaultError)
	case "reset-noop":
		mode.Store(resetFaultNoop)
	case "healthy":
	default:
		t.Fatalf("unknown scenario %q", scenario)
	}

	// Input 2: principal 0 reads project A. The model is empty, so the oracle
	// expects a deny; the grant from input 1 is still in the database unless the
	// reset worked.
	runAPISeqIteration(t, w, []byte{0xFF, 2, 3, 0})
}

func TestAPISeqFailedResetEndsAsInvalidRun(t *testing.T) {
	if os.Getenv(resetScenarioEnv) != "" {
		t.Skip("running as a subprocess helper")
	}
	run := func(t *testing.T, scenario string) (string, error) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestAPISeqResetScenario_Helper$", "-test.v")
		cmd.Env = append(os.Environ(), resetScenarioEnv+"="+scenario)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("healthy reset is a clean run", func(t *testing.T) {
		out, err := run(t, "healthy")
		if err != nil {
			t.Fatalf("the two-input scenario must pass when the reset works (negative control), got %v:\n%s", err, out)
		}
	})
	for _, scenario := range []string{"reset-error", "reset-noop"} {
		t.Run(scenario, func(t *testing.T) {
			out, err := run(t, scenario)
			if err == nil {
				t.Fatalf("a reset that did not take effect must fail the run, but the helper exited 0:\n%s", out)
			}
			if strings.Contains(out, "AUTHZ BYPASS") {
				t.Fatalf("a lost reset was reported as an authorization finding:\n%s", out)
			}
			if !strings.Contains(out, "INVALID RUN: reset") {
				t.Fatalf("the run did not end as INVALID RUN: reset:\n%s", out)
			}
		})
	}
}
