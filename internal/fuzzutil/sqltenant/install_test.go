package sqltenant

import "testing"

func TestRunRejectsUnknownMode(t *testing.T) {
	for _, mode := range []string{"ENFORCE", "enforce ", "yes", "true", "2"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv(EnvMode, mode)
			called := false
			code := Run(func() int { called = true; return 0 }, func() []any { return nil })
			if code != 1 || called {
				t.Fatalf("Run(mode=%q) = %d, ran tests = %v; want 1 without running", mode, code, called)
			}
		})
	}
}

func TestRunOffModesRunUnchanged(t *testing.T) {
	for _, mode := range []string{"", "0"} {
		t.Setenv(EnvMode, mode)
		if got := Run(func() int { return 7 }, func() []any { t.Fatal("models called while off"); return nil }); got != 7 {
			t.Fatalf("Run(mode=%q) = %d, want the test code 7", mode, got)
		}
	}
}

func TestInstallRejectsSecondOracle(t *testing.T) {
	prev := active.Load()
	t.Cleanup(func() { active.Store(prev) })
	active.Store(nil)
	o1 := NewOracle(testSchema())
	Install(o1)
	Install(o1) // the same oracle again is fine
	defer func() {
		if recover() == nil {
			t.Fatal("Install with a different oracle did not panic")
		}
	}()
	Install(NewOracle(testSchema()))
}
