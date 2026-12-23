// Code generated from internal/fuzzutil/milestone.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package fuzzutil

import "sync/atomic"

// MaxMilestones is the number of distinct milestone ids Milestone can emit.
// Ids are 0..MaxMilestones-1; a harness declares its own named constants in
// that range.
const MaxMilestones = 16

// milestoneSink gives every milestone case a side effect the compiler cannot
// drop, so each case stays its own basic block and, under `go test -fuzz`
// (cmd/compile -d=libfuzzer), its own coverage counter.
var milestoneSink [MaxMilestones]atomic.Uint32

// Milestone emits the synthetic coverage edge for milestone id: a basic block
// that executes only when the caller's milestone predicate holds. The fuzzing
// engine treats a newly hit counter as new coverage, so an input that reaches
// a milestone for the first time is retained in the corpus even when it
// touched no new line of the code under test (Locus-style milestone
// predicates; see docs/fuzzing/milestones/).
//
// Milestone keeps no per-input state and allocates nothing. Calling it twice
// in one input only raises the hit count of the same counter, which the
// engine buckets; use MilestoneSet.Reach for a once-per-input edge. An id
// outside 0..MaxMilestones-1 panics: it is a harness programming error, and a
// silent no-op would make a milestone look unreachable.
//
// What it does NOT do: it does not prove the edge is instrumented. That is
// TestMilestone_EachIDHitsOnlyItsOwnCase's job for the case layout (one case
// per id, checked against the sink), and the pre-registered pve01 run's job
// for the real engine.
func Milestone(id int) {
	switch id {
	case 0:
		milestoneSink[0].Add(1)
	case 1:
		milestoneSink[1].Add(1)
	case 2:
		milestoneSink[2].Add(1)
	case 3:
		milestoneSink[3].Add(1)
	case 4:
		milestoneSink[4].Add(1)
	case 5:
		milestoneSink[5].Add(1)
	case 6:
		milestoneSink[6].Add(1)
	case 7:
		milestoneSink[7].Add(1)
	case 8:
		milestoneSink[8].Add(1)
	case 9:
		milestoneSink[9].Add(1)
	case 10:
		milestoneSink[10].Add(1)
	case 11:
		milestoneSink[11].Add(1)
	case 12:
		milestoneSink[12].Add(1)
	case 13:
		milestoneSink[13].Add(1)
	case 14:
		milestoneSink[14].Add(1)
	case 15:
		milestoneSink[15].Add(1)
	default:
		panic("fuzzutil.Milestone: id out of range")
	}
}

// MilestoneSet records which milestones one input reached and emits each
// milestone's edge at most once for that input. Use one zero-value
// MilestoneSet per input (a local variable in the fuzz body); it is not safe
// for concurrent use.
//
// Emit=false records without emitting any edge: the "without milestones" arm
// of the pre-registered measurement runs the same harness and the same
// predicates, so only the synthetic edges differ between the arms.
type MilestoneSet struct {
	Emit bool
	hit  uint16
}

// Reach marks id reached. The first Reach of an id in this set emits
// Milestone(id) when s.Emit is true; later calls do nothing.
func (s *MilestoneSet) Reach(id int) {
	if id < 0 || id >= MaxMilestones {
		panic("fuzzutil.MilestoneSet.Reach: id out of range")
	}
	bit := uint16(1) << id
	if s.hit&bit != 0 {
		return
	}
	s.hit |= bit
	if s.Emit {
		Milestone(id)
	}
}

// Has reports whether id was reached.
func (s *MilestoneSet) Has(id int) bool {
	return id >= 0 && id < MaxMilestones && s.hit&(uint16(1)<<id) != 0
}

// Mask returns the reached set as a bit mask (bit i = milestone i).
func (s *MilestoneSet) Mask() uint16 { return s.hit }
