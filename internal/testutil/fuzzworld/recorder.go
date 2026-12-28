package fuzzworld

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
)

// RecTB records what one fuzz input reports (every Error and Fatal) instead of
// failing the subtest, so two worlds can be compared verdict for verdict. Fatal
// and FailNow end the input's goroutine, as for a real *testing.T. Everything
// it does not override (Cleanup, TempDir, Skip, ...) goes to the embedded TB.
//
// It lives here and not in a _test.go file because its methods are named
// Fatal, Errorf and Helper: the adr_text_only closure check treats every name
// a test file declares as a way into that file, and those names are mentioned
// by every test.
type RecTB struct {
	testing.TB
	mu   sync.Mutex
	msgs []string
}

// NewRecTB wraps tb.
func NewRecTB(tb testing.TB) *RecTB { return &RecTB{TB: tb} }

// Msgs returns what was reported so far, in order.
func (r *RecTB) Msgs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.msgs...)
}

func (r *RecTB) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, s)
}

func (r *RecTB) Helper()                           {}
func (r *RecTB) Logf(string, ...any)               {}
func (r *RecTB) Log(...any)                        {}
func (r *RecTB) Errorf(format string, args ...any) { r.add(fmt.Sprintf(format, args...)) }
func (r *RecTB) Error(args ...any)                 { r.add(fmt.Sprint(args...)) }
func (r *RecTB) Fail()                             { r.add("Fail()") }
func (r *RecTB) FailNow()                          { runtime.Goexit() }
func (r *RecTB) Fatalf(format string, args ...any) {
	r.add(fmt.Sprintf(format, args...))
	runtime.Goexit()
}
func (r *RecTB) Fatal(args ...any) {
	r.add(fmt.Sprint(args...))
	runtime.Goexit()
}
