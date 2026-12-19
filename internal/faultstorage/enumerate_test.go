package faultstorage

import (
	"context"
	"errors"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// twoReadsWorld is a world whose operation reads one project twice and reports
// whether both reads succeeded. swallow makes the operation ignore an error on
// the second read: the shape of a decision that fails open.
func twoReadsWorld(t *testing.T, swallow bool) func() World[bool] {
	return func() World[bool] {
		real, _ := newFaultTestReal(t)
		w := NewFaultyStorage(real, nil)
		p, err := w.CreateProject(context.Background(), &models.Project{Name: "p"})
		if err != nil {
			t.Fatalf("CreateProject: %v", err)
		}
		return World[bool]{Storage: w, Op: func() bool {
			if _, err := w.GetProject(context.Background(), p.ID); err != nil {
				return false
			}
			if _, err := w.GetProject(context.Background(), p.ID); err != nil && !swallow {
				return false
			}
			return true
		}}
	}
}

func TestFaultPoints_NumbersCallsPerMethodInOrder(t *testing.T) {
	got := FaultPoints([]CallRecord{{Method: "A"}, {Method: "B"}, {Method: "A"}})
	want := []FaultPoint{{"A", 1}, {"B", 1}, {"A", 2}}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("point %d: got %v, want %v", i, got[i], want[i])
		}
	}
}

// TestEnumerateFaultPoints_FaultsEveryCallOnceAndExcludesSetup: the baseline
// sees only the operation's two reads (not the world's CreateProject), and each
// read is faulted once per kind, with the fault firing every time.
func TestEnumerateFaultPoints_FaultsEveryCallOnceAndExcludesSetup(t *testing.T) {
	base, points, trials, err := EnumerateFaultPoints(twoReadsWorld(t, false),
		[]FaultKind{KindError, KindPanic}, 4, errors.New("injected"))
	if err != nil {
		t.Fatal(err)
	}
	if !base {
		t.Fatal("baseline must succeed")
	}
	if len(points) != 2 || points[0] != (FaultPoint{"GetProject", 1}) || points[1] != (FaultPoint{"GetProject", 2}) {
		t.Fatalf("points = %v, want [GetProject#1 GetProject#2]", points)
	}
	if len(trials) != 4 {
		t.Fatalf("got %d trials, want 4", len(trials))
	}
	for _, tr := range trials {
		if !tr.Fired {
			t.Fatalf("%v/%v did not fire", tr.Point, tr.Kind)
		}
		if tr.Kind == KindPanic && tr.Panicked == nil {
			t.Fatalf("%v/panic was not recovered into the trial", tr.Point)
		}
		if tr.Kind == KindError && tr.Outcome {
			t.Fatalf("%v/error: a faithful operation must report the failure", tr.Point)
		}
	}
}

// TestEnumerateFaultPoints_RevealsASwallowedError is the red half: the
// swallowing operation still reports success when its second read is faulted,
// and exactly that trial shows it.
func TestEnumerateFaultPoints_RevealsASwallowedError(t *testing.T) {
	_, _, trials, err := EnumerateFaultPoints(twoReadsWorld(t, true), []FaultKind{KindError}, 4, errors.New("injected"))
	if err != nil {
		t.Fatal(err)
	}
	var openAt []FaultPoint
	for _, tr := range trials {
		if tr.Fired && tr.Outcome {
			openAt = append(openAt, tr.Point)
		}
	}
	if len(openAt) != 1 || openAt[0] != (FaultPoint{"GetProject", 2}) {
		t.Fatalf("success under fault at %v, want exactly [GetProject#2]", openAt)
	}
}

func TestBaseline_RefusesMorePointsThanTheBound(t *testing.T) {
	_, points, err := Baseline(twoReadsWorld(t, false), 1)
	if !errors.Is(err, ErrTooManyFaultPoints) {
		t.Fatalf("err = %v, want ErrTooManyFaultPoints", err)
	}
	if len(points) != 2 {
		t.Fatalf("points = %v, want both reported", points)
	}
}
