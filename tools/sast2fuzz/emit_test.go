package sast2fuzz

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func emitFixtures(t *testing.T, root string) map[string][]byte {
	t.Helper()
	files, err := Emit(root, "example.com/synth", loadFixtures(t, root)).Files()
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestEmit_GoldenAndDeterministic(t *testing.T) {
	a := emitFixtures(t, synthRoot(t))
	b := emitFixtures(t, synthRoot(t)) // a different temp root must not change a byte
	if len(a) != len(b) {
		t.Fatalf("two runs produced %d and %d files", len(a), len(b))
	}
	for p := range a {
		if !bytes.Equal(a[p], b[p]) {
			t.Errorf("%s differs between two runs", p)
		}
	}
	golden(t, "emit", a)
}

// TestEmit_SkeletonsInertAndBeaconed checks every skeleton is disabled until
// reviewed and names each of its alerts in a beacon line and an oracle marker.
func TestEmit_SkeletonsInertAndBeaconed(t *testing.T) {
	root := synthRoot(t)
	plan := Emit(root, "example.com/synth", loadFixtures(t, root))
	if len(plan.Harness) != 7 {
		t.Fatalf("got %d harnesses, want 7", len(plan.Harness))
	}
	for _, h := range plan.Harness {
		src, err := h.Render()
		if err != nil {
			t.Fatal(err)
		}
		s := string(src)
		body := s[strings.Index(s, "func "+h.Fuzz+"("):]
		if !strings.HasPrefix(strings.TrimSpace(strings.SplitN(body, "\n", 3)[1]), "f.Skip(") {
			t.Errorf("%s: f.Skip is not the first statement", h.File)
		}
		for _, a := range h.Alerts {
			if !strings.Contains(s, "//sast2fuzz:beacon id="+a.ID+" ") {
				t.Errorf("%s: no beacon for %s", h.File, a.ID)
			}
			if !strings.Contains(s, "one of: ") || !strings.Contains(s, a.ID) {
				t.Errorf("%s: no oracle marker hint for %s", h.File, a.ID)
			}
		}
		for _, todo := range []string{"TODO(fixture)", "TODO(oracle)"} {
			if !strings.Contains(s, todo) {
				t.Errorf("%s: missing %s", h.File, todo)
			}
		}
	}
}

// TestEmit_SkeletonsCompile writes the skeletons into a copy of the synthetic
// module and runs go vet: compile-only, the skeletons are never executed.
func TestEmit_SkeletonsCompile(t *testing.T) {
	root := synthRoot(t)
	if _, err := Emit(root, "example.com/synth", loadFixtures(t, root)).Write(root); err != nil {
		t.Fatal(err)
	}
	vetCompileOnly(t, root)
}

func TestPlanWrite_RefusesForeignFiles(t *testing.T) {
	root := synthRoot(t)
	plan := Emit(root, "example.com/synth", loadFixtures(t, root))
	out := t.TempDir()
	if _, err := plan.Write(out); err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Write(out); err != nil {
		t.Fatalf("rewriting own output: %v", err)
	}
	victim := filepath.Join(out, filepath.FromSlash(plan.Harness[0].File))
	if err := os.WriteFile(victim, []byte("package x // hand-written\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Write(out); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("overwrote a hand-written file: %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "package x // hand-written\n" {
		t.Fatal("hand-written file was modified")
	}
}

func TestTargetCallable(t *testing.T) {
	cases := []struct {
		t    Target
		want bool
	}{
		{Target{Name: "F", Params: []string{"string", "[]byte"}}, true},
		{Target{Name: "F", Params: []string{"context.Context", "int"}}, true},
		{Target{Name: "M", Recv: "*T", Params: []string{"string"}}, true},
		{Target{Name: "F", Params: []string{"*http.Request"}}, false},
		{Target{Name: "F", Generic: true}, false},
		{Target{Name: "init"}, false},
	}
	for _, c := range cases {
		if got := c.t.Callable(); got != c.want {
			t.Errorf("%+v.Callable() = %v, want %v", c.t, got, c.want)
		}
	}
}
