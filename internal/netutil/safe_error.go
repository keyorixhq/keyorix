package netutil

import (
	"context"
	"errors"
	"net"
	"syscall"
)

// Fixed error texts. A failed http.Client.Do or a response body the connector cannot
// parse is built, in whole or in part, from bytes the remote server chose: a redirect
// target in the *url.Error layer, net/http's malformed-status and malformed-head text,
// a JSON decoder's echo of the offending character or literal. Those bytes must not
// reach an error that is logged or shown to an operator (rule #4062, KFZ-2026-181 and
// KFZ-2026-191), so callers print one of these instead.
const (
	TextRequestCanceled = "request canceled"
	TextRequestTimedOut = "request timed out"
	TextServerFailure   = "server unreachable or sent an invalid response"
	TextConnRefused     = "connection refused"
	TextDialRefused     = "netutil: refusing to dial a disallowed address"
	TextMalformedJSON   = "response is not valid JSON of the expected shape"
)

type safeTransportError struct {
	msg   string
	cause error
}

func (e *safeTransportError) Error() string { return e.msg }
func (e *safeTransportError) Unwrap() error { return e.cause }

// SafeTransportError returns an error with a fixed text for a failed request or a
// failed body read. The cause stays on the Unwrap chain, so errors.Is(err,
// context.DeadlineExceeded) and friends keep working, but its text is never printed.
// nil in, nil out.
func SafeTransportError(err error) error {
	if err == nil {
		return nil
	}
	var ne net.Error
	var dr *DialRefusedError
	switch {
	case errors.As(err, &dr):
		// Our own egress guard: the text is ours, not the server's. The host and address
		// the guard saw are left out, since a followed redirect could supply the host.
		return &safeTransportError{msg: TextDialRefused, cause: err}
	case errors.Is(err, syscall.ECONNREFUSED):
		return &safeTransportError{msg: TextConnRefused, cause: err}
	case errors.Is(err, context.Canceled):
		return &safeTransportError{msg: TextRequestCanceled, cause: err}
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return &safeTransportError{msg: TextRequestTimedOut, cause: err}
	default:
		return &safeTransportError{msg: TextServerFailure, cause: err}
	}
}

// DialRefusedError is returned by the egress-guarded dialer when it refuses an address.
// It is a type so that SafeTransportError can tell the guard's own refusal, whose text is
// ours, from a failure whose text a remote server could have shaped.
type DialRefusedError struct{ msg string }

func (e *DialRefusedError) Error() string { return e.msg }
