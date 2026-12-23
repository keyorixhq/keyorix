- **INV-FUZZUTIL-milestone-edges-distinct-and-once-per-input** Each
  `fuzzutil.Milestone` id reaches its own switch case and touches only its own
  sink, so under `go test -fuzz` (cmd/compile `-d=libfuzzer`) each id is its
  own coverage counter; `MilestoneSet.Reach` emits an id's edge at most once
  per set (one set per input), emits nothing when `Emit` is false (the control
  arm of a milestone measurement), and allocates nothing. Why:
  MILESTONE-PREDICATES-1. Two ids sharing a case would merge two milestones
  into one edge and silently void a with/without measurement; an allocation
  would be billed to the input by the cost oracles fuzzutil runs inside. NOT
  covered: that the Go toolchain instruments `internal/fuzzutil` in a real
  fuzz build (checked once by hand with `go tool objdump` on a `-d=libfuzzer`
  build: 16 distinct counter offsets, one per case; the pre-registered pve01
  run in `docs/fuzzing/milestones/admin-rank-ceiling.md` checks it end to end).
  Guard: `TestMilestone_EachIDHitsOnlyItsOwnCase`,
  `TestMilestoneSet_ReachEmitsOncePerInput`,
  `TestMilestoneSet_EmitFalseRecordsWithoutEdge` and
  `TestMilestoneSet_ReachAllocatesNothing` in
  `internal/fuzzutil/milestone_test.go`.
