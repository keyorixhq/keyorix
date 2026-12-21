// Package arithcheck holds checked-arithmetic assertions and a boundary-value
// table for fuzz harnesses and tests.
//
// A harness calls the code under test, which did some integer arithmetic on a
// length, count, offset, duration or limit, and hands the operands and the
// result to one of the checks. Each check recomputes the answer with math/big
// (no wrap-around possible) and reports when the result differs:
//
//	MulCheck     got must be exactly a*b
//	AddCheck     got must be exactly a+b
//	NarrowCheck  got must hold exactly the value of src (no truncation, no
//	             sign flip) after a conversion to a narrower or other-signed type
//
// The *Violation twins return the error instead of reporting it, for a caller
// that wants to branch on it or to assert it in a unit test. MulFits, AddFits
// and Fits answer "is the exact result representable in T", which is what a
// harness asks before deciding whether the code under test should have
// accepted the input or refused it.
//
// Values[T] returns the boundary values that fit in T (0, -1, the edges of the
// 8-, 16-, 32- and 64-bit ranges and their neighbours, 1<<31, 1<<32, ...), for
// f.Add seeds and table-driven tests.
//
// What this does NOT verify: that the code under test is handed a sensible
// operand (a check sees the numbers, not where they came from); arithmetic the
// harness did not route through a check (a conversion buried in a helper that
// the harness never calls is still unchecked); floating point; or anything
// about the value after the arithmetic (a correct a*b can still be an
// unreasonable size). It is not a replacement for a bound on the input.
package arithcheck

import (
	"fmt"
	"math/big"
)

// Integer is every built-in integer type and the named types over them
// (time.Duration is a ~int64).
type Integer interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 |
		~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr
}

// Reporter is the part of *testing.T the checks use. A *testing.F's inner
// *testing.T and a *testing.B satisfy it; a unit test passes a recorder.
type Reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// Big returns v as an arbitrary-precision integer.
func Big[T Integer](v T) *big.Int {
	if v < 0 {
		return big.NewInt(int64(v))
	}
	return new(big.Int).SetUint64(uint64(v))
}

// Fits reports whether v is representable in T.
func Fits[T Integer](v *big.Int) bool {
	var d T
	switch {
	case v.IsInt64():
		d = T(v.Int64())
	case v.IsUint64():
		d = T(v.Uint64())
	default:
		return false
	}
	return Big(d).Cmp(v) == 0
}

// MulFits reports whether a*b is representable in T.
func MulFits[T Integer](a, b T) bool {
	return Fits[T](new(big.Int).Mul(Big(a), Big(b)))
}

// AddFits reports whether a+b is representable in T.
func AddFits[T Integer](a, b T) bool {
	return Fits[T](new(big.Int).Add(Big(a), Big(b)))
}

// MulViolation returns nil when got is exactly a*b, else a description.
func MulViolation[T Integer](what string, a, b, got T) error {
	return exactViolation[T](what, "*", new(big.Int).Mul(Big(a), Big(b)), Big(a), Big(b), Big(got))
}

// AddViolation returns nil when got is exactly a+b, else a description.
func AddViolation[T Integer](what string, a, b, got T) error {
	return exactViolation[T](what, "+", new(big.Int).Add(Big(a), Big(b)), Big(a), Big(b), Big(got))
}

func exactViolation[T Integer](what, op string, exact, a, b, got *big.Int) error {
	if exact.Cmp(got) == 0 {
		return nil
	}
	var z T
	if !Fits[T](exact) {
		return fmt.Errorf("%s: %s %s %s = %s does not fit in %T, but the code reported %s (wrapped)", what, a, op, b, exact, z, got)
	}
	return fmt.Errorf("%s: %s %s %s = %s, but the code reported %s", what, a, op, b, exact, got)
}

// NarrowViolation returns nil when got carries exactly the value of src, else
// a description of the loss.
func NarrowViolation[S, D Integer](what string, src S, got D) error {
	if Big(src).Cmp(Big(got)) == 0 {
		return nil
	}
	var z D
	return fmt.Errorf("%s: converting %s to %T gave %s (value changed)", what, Big(src), z, Big(got))
}

// MulCheck reports through r when got is not exactly a*b. It returns whether
// the check passed.
func MulCheck[T Integer](r Reporter, what string, a, b, got T) bool {
	r.Helper()
	return report(r, MulViolation(what, a, b, got))
}

// AddCheck reports through r when got is not exactly a+b.
func AddCheck[T Integer](r Reporter, what string, a, b, got T) bool {
	r.Helper()
	return report(r, AddViolation(what, a, b, got))
}

// NarrowCheck reports through r when got does not carry exactly the value of src.
func NarrowCheck[S, D Integer](r Reporter, what string, src S, got D) bool {
	r.Helper()
	return report(r, NarrowViolation(what, src, got))
}

func report(r Reporter, err error) bool {
	if err == nil {
		return true
	}
	r.Helper()
	r.Errorf("arithmetic oracle: %v", err)
	return false
}
