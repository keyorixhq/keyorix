// Code generated from internal/fuzzutil/milestone_test.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package fuzzutil

import "testing"

func sinkSnapshot() [MaxMilestones]uint32 {
	var s [MaxMilestones]uint32
	for i := range s {
		s[i] = milestoneSink[i].Load()
	}
	return s
}

// TestMilestone_EachIDHitsOnlyItsOwnCase pins the case layout Milestone's
// synthetic edges depend on: id k reaches the case that touches sink k and no
// other. A copy-paste slip (two cases sharing a sink, or a missing case
// falling through to default) would merge two milestones into one edge.
func TestMilestone_EachIDHitsOnlyItsOwnCase(t *testing.T) {
	for id := range MaxMilestones {
		before := sinkSnapshot()
		Milestone(id)
		after := sinkSnapshot()
		for k := range MaxMilestones {
			want := before[k]
			if k == id {
				want++
			}
			if after[k] != want {
				t.Fatalf("Milestone(%d): sink[%d] went %d -> %d, want %d", id, k, before[k], after[k], want)
			}
		}
	}
}

func TestMilestone_OutOfRangePanics(t *testing.T) {
	for _, id := range []int{-1, MaxMilestones} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("Milestone(%d) did not panic", id)
				}
			}()
			Milestone(id)
		}()
	}
}

// TestMilestoneSet_ReachEmitsOncePerInput: the edge fires on the first Reach
// of an id in a set and never again in that set; a fresh set (the next input)
// fires again.
func TestMilestoneSet_ReachEmitsOncePerInput(t *testing.T) {
	before := sinkSnapshot()
	s := MilestoneSet{Emit: true}
	s.Reach(3)
	s.Reach(3)
	s.Reach(3)
	if got := sinkSnapshot()[3] - before[3]; got != 1 {
		t.Fatalf("three Reach(3) in one set emitted %d edges, want 1", got)
	}
	if !s.Has(3) || s.Has(4) || s.Mask() != 1<<3 {
		t.Fatalf("set state wrong: has3=%v has4=%v mask=%b", s.Has(3), s.Has(4), s.Mask())
	}
	next := MilestoneSet{Emit: true}
	next.Reach(3)
	if got := sinkSnapshot()[3] - before[3]; got != 2 {
		t.Fatalf("a fresh set did not emit again: total %d, want 2", got)
	}
}

// TestMilestoneSet_EmitFalseRecordsWithoutEdge is the control arm's contract:
// same bookkeeping, no synthetic edge.
func TestMilestoneSet_EmitFalseRecordsWithoutEdge(t *testing.T) {
	before := sinkSnapshot()
	var s MilestoneSet
	for id := range MaxMilestones {
		s.Reach(id)
	}
	if sinkSnapshot() != before {
		t.Fatal("Emit=false touched a milestone sink")
	}
	if s.Mask() != 0xFFFF {
		t.Fatalf("mask %b, want all 16 bits", s.Mask())
	}
}

// TestMilestoneSet_ReachAllocatesNothing: fuzzutil runs inside closures the
// cost oracles measure (INVARIANTS.md preamble), so the per-input path must
// not allocate.
func TestMilestoneSet_ReachAllocatesNothing(t *testing.T) {
	allocs := testing.AllocsPerRun(100, func() {
		s := MilestoneSet{Emit: true}
		for id := range MaxMilestones {
			s.Reach(id)
			s.Reach(id)
		}
	})
	if allocs != 0 {
		t.Fatalf("MilestoneSet.Reach allocated %.1f times per run, want 0", allocs)
	}
}
