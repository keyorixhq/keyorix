package core

import "time"

// raceInterleaveArrival is the sync-point arrival budget for the cross-replica
// race tests RACE-INTERLEAVE-1 rewrote from a blind raceReplicas barrier to a
// forced orderABAcAa (interleave_sync_points_test.go). In each of them the
// guarded code keeps replica B from reaching its write while replica A sits
// paused at its own, so B NOT arriving is the expected outcome and the budget
// is pure wall-clock on the green path. It does not decide any verdict: a
// replica that arrives later than this is still released and still runs to
// completion, and every test asserts the final rows, not the trace.
const raceInterleaveArrival = 5 * time.Second
