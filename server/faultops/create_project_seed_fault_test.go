// create_project_seed_fault_test.go — FAULT-TRIAGE-1. A project's default
// environments are part of its create (core seedProjectEnvironment): a fault on any
// environment insert fails the create on REST and gRPC alike and leaves nothing
// behind, so no oracle row is needed. Before, the project committed without the
// environment, the op answered success, and oracle (a) flagged the gRPC op
// (GRPC ProjectService.CreateProject, WithTransaction#2/error, the first seed's
// savepoint); the REST op had a by-design row that accepted it.
package faultops

import (
	"fmt"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

func TestCreateProjectSeedFault_FailsTheCreateAndLeavesNothing(t *testing.T) {
	ops := []string{"REST POST /api/v1/projects", "GRPC keyorix.v1.ProjectService.CreateProject"}
	kinds := []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError}
	for _, op := range ops {
		// One call per default environment (development, staging, production).
		for nth := 1; nth <= 3; nth++ {
			for _, kind := range kinds {
				t.Run(fmt.Sprintf("%s/CreateEnvironment#%d/%s", op, nth, kind), func(t *testing.T) {
					in, outcome, reason := driveFaultCase(t, op, "CreateEnvironment", nth, kind)
					if outcome != driveObserved {
						t.Fatalf("could not drive the case (%s: %s): a pin that cannot run proves nothing", outcome, reason)
					}
					if in.result.Success {
						t.Fatalf("a create that could not seed an environment must not report success")
					}
					if diff := diffTables(in.before, in.after); len(diff) != 0 {
						t.Fatalf("the failed create left state behind (tables differing from before: %v)", diff)
					}
					sink := &driveSink{t: t}
					checkOraclesReporting(sink, in)
					for _, f := range sink.findings {
						t.Error(f)
					}
				})
			}
		}
	}
}
