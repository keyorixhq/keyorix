package localca

import (
	"errors"
	"fmt"
)

// Problem is the machine-readable class of a localca failure. The set is
// closed: diagnose code switches over it, and Detail carries the plain words.
type Problem string

const (
	// Names (ParseNames and the templates built from them).
	ProblemNamesEmpty         Problem = "names-empty"
	ProblemNamesTooMany       Problem = "names-too-many"
	ProblemNameInvalid        Problem = "name-invalid"
	ProblemNameWildcard       Problem = "name-wildcard"
	ProblemNameLoopbackMixed  Problem = "name-loopback-mixed"
	ProblemLifetimeInvalid    Problem = "lifetime-invalid"
	ProblemClockImplausible   Problem = "clock-implausible"
	ProblemMalformedCert      Problem = "certificate-malformed"
	ProblemNotYetValid        Problem = "not-yet-valid"
	ProblemExpired            Problem = "expired"
	ProblemNotChained         Problem = "not-chained"
	ProblemNameOutsideCA      Problem = "name-outside-constraints"
	ProblemNameNotCovered     Problem = "name-not-covered"
	ProblemNameNotConfigured  Problem = "name-not-configured"
	ProblemWrongKeyUsage      Problem = "wrong-key-usage"
	ProblemIssuerInvalid      Problem = "issuer-invalid"
	ProblemPassphraseTooShort Problem = "passphrase-too-short"
	ProblemPassphraseWrong    Problem = "passphrase-wrong-or-export-damaged"
	ProblemExportMalformed    Problem = "export-malformed"
	ProblemRootKeyMismatch    Problem = "root-key-mismatch"
	ProblemSealFailed         Problem = "seal-failed"
	ProblemOpenFailed         Problem = "open-failed"
	ProblemKeyGeneration      Problem = "key-generation-failed"
	ProblemRootKeyGone        Problem = "root-key-gone"
)

// Error is the one error type this package returns. Detail is a complete
// sentence in plain words (no key material, ever); Names lists the offending
// names when there are any.
type Error struct {
	Problem Problem
	Detail  string
	Names   []string
	cause   error
}

func (e *Error) Error() string { return e.Detail }
func (e *Error) Unwrap() error { return e.cause }

func newError(p Problem, cause error, names []string, format string, args ...any) *Error {
	return &Error{Problem: p, Detail: fmt.Sprintf(format, args...), Names: names, cause: cause}
}

// ProblemOf returns the Problem of err when err is (or wraps) an *Error.
func ProblemOf(err error) (Problem, bool) {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Problem, true
	}
	return "", false
}

// IsProblem reports whether err is (or wraps) an *Error of class p.
func IsProblem(err error, p Problem) bool {
	got, ok := ProblemOf(err)
	return ok && got == p
}
