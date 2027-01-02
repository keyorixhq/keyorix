// retry.go -- CLI-RETRY-429-1. When the server says "not now" (429, or 503 with Retry-After),
// the transport every client in this CLI is built on waits and sends the request again, a
// small fixed number of times, instead of failing a script on a busy moment.
//
// What is repeated is decided by what the server promised, never by hope:
//   - 429 was refused before any work: any method is repeated.
//   - 503 on GET/HEAD/OPTIONS is repeated (a read changes nothing), except the answer that
//     says a mutation was partly applied.
//   - 503 on a request that changes something is repeated only for the answers written before
//     the handler runs: the two fixed "lookup failed" sentences of the auth gates, and the
//     admission refusal (`error: Overloaded`, ADR-142), which the server sends without running
//     the handler. storage_unavailable is NOT among them: the server also answers it when a commit's
//     outcome is unknown (COMMIT-OUTCOME-503-1), with the same text, so the change may have
//     landed. Nor is audit_unavailable (a withheld credential can already be committed), the
//     partly-applied answer, the SQLite write-gate "busy" answer (a request may have run
//     several write transactions), or anything unknown.
//   - login, MFA, password and other credential calls are never repeated, whatever the answer.
//
// Waiting is bounded (one wait, the total, the number of retries), honours Retry-After as a
// minimum (seconds or an HTTP date) plus jitter, says on stderr that it waits and how long,
// never touches stdout, and ends at once when the request's context ends or the process gets
// Ctrl-C (the CLI installs no handler, so the default kills the process mid-wait).
// KEYORIX_NO_RETRY=1 switches it off. The final answer, when retries run out or the server
// asks for more than the bounds allow, is returned unchanged, so exit codes are the same.
package apiclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// NoRetryEnv switches the wait-and-retry off when set to anything but "", "0" or "false".
const NoRetryEnv = "KEYORIX_NO_RETRY"

const (
	// retryMaxRetries is how many times a request is sent again after the first answer.
	retryMaxRetries = 3
	// retryMaxWait bounds one wait: a server asking for longer is not waited for.
	retryMaxWait = 20 * time.Second
	// retryMaxTotal bounds all waits of one request together; it stays well under
	// requestTimeout (60s), which also covers the retried round trips.
	retryMaxTotal = 30 * time.Second
	// retryMinWait is used when the server names no usable wait (429 without Retry-After) and
	// when it names zero, so a retry never becomes a hot loop.
	retryMinWait = time.Second
	// retryPeekBytes bounds how much of a 503 body is read to learn whether it is safe to repeat.
	retryPeekBytes = 16 << 10
)

// retryOut is where the "waiting" line goes. Never stdout.
var retryOut io.Writer = os.Stderr

// retrySleep waits d or until ctx ends; it returns ctx's error in the second case.
var retrySleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// retryJitter returns d plus up to a quarter of d, so many scripts released by the same
// Retry-After do not come back in the same instant. It never returns less than d.
var retryJitter = func(d time.Duration) time.Duration {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails since Go 1.24; on a failure the jitter is simply zero
	return d + time.Duration(binary.BigEndian.Uint64(b[:])%uint64(int64(d)/4+1))
}

// retryNow is the clock Retry-After dates are measured against.
var retryNow = time.Now

func retryDisabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(NoRetryEnv))) {
	case "", "0", "false":
		return false
	}
	return true
}

// retryTransport repeats the requests described in the file comment. It sits outside the
// response-size cap, so a body it peeks at is already bounded.
type retryTransport struct {
	base http.RoundTripper
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if retryDisabled() || !requestMayBeRepeated(req) {
		return t.base.RoundTrip(req)
	}
	var waited time.Duration
	for attempt := 0; ; attempt++ {
		resp, err := t.base.RoundTrip(req)
		if err != nil || resp == nil {
			return resp, err
		}
		if attempt >= retryMaxRetries || !answerMayBeRepeated(req, resp) {
			return resp, nil
		}
		wait, ok := retryWait(resp, attempt)
		if !ok {
			return resp, nil
		}
		if wait > retryMaxWait || waited+wait > retryMaxTotal {
			_, _ = fmt.Fprintf(retryOut, "keyorix: the server is busy (HTTP %d) and asks to wait %s; not waiting that long, giving up.\n", resp.StatusCode, roundWait(wait))
			return resp, nil
		}
		next, err := rewind(req)
		if err != nil {
			return resp, nil
		}
		_, _ = fmt.Fprintf(retryOut, "keyorix: the server is busy (HTTP %d); waiting %s before retry %d of %d (Ctrl-C to stop; %s=1 turns this off).\n",
			resp.StatusCode, roundWait(wait), attempt+1, retryMaxRetries, NoRetryEnv)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, retryPeekBytes)) // let the connection be reused
		_ = resp.Body.Close()
		if err := retrySleep(req.Context(), wait); err != nil {
			return nil, err
		}
		waited += wait
		req = next
	}
}

// roundWait prints a wait in whole tenths of a second at most, never "0s" for a real wait.
func roundWait(d time.Duration) time.Duration {
	if d < time.Second {
		return d.Round(100 * time.Millisecond)
	}
	return d.Round(time.Second)
}

// rewind returns a fresh copy of req for another send, with a new body when it has one.
func rewind(req *http.Request) (*http.Request, error) {
	next := req.Clone(req.Context())
	if req.Body == nil || req.Body == http.NoBody {
		return next, nil
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	next.Body = body
	return next, nil
}

// requestMayBeRepeated says whether req may ever be sent twice: never a credential call, and
// never a body that cannot be replayed.
func requestMayBeRepeated(req *http.Request) bool {
	if req.URL == nil {
		return false
	}
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return false
	}
	p := strings.ToLower(req.URL.Path)
	if strings.Contains(p, "password") || strings.Contains(p, "mfa") || strings.Contains(p, "webauthn") ||
		strings.Contains(p, "passkey") || strings.Contains(p, "stepup") || strings.Contains(p, "recovery-code") {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		switch seg {
		case "login", "logout", "refresh", "setup", "sso", "oidc", "saml", "totp":
			return false
		}
	}
	// Anything else under /auth/ that changes state (tokens, sessions, impersonation) is a
	// credential call too; only reads of it are repeated.
	if strings.Contains(p, "/auth/") && !isSafeMethod(req.Method) {
		return false
	}
	return true
}

func isSafeMethod(m string) bool {
	switch m {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// Fixed sentences of the auth gates' 503 (server/middleware/auth.go,
// server/http/handlers/authorize_unavailable.go): the lookup failed before the handler ran,
// nothing was changed. The SQLite write-gate sentence shares the code and is not listed.
const (
	msgAuthorizeUnavailable      = "authorization temporarily unavailable, please retry"
	msgAuthenticationUnavailable = "authentication temporarily unavailable, please retry"
)

// codeOverloaded is the `error` of the admission refusal (server/middleware admissionRefusedBody,
// which this separate module cannot import): 503 with Retry-After, written before any handler runs.
const codeOverloaded = "Overloaded"

// answerMayBeRepeated applies the rules of the file comment to one answer. For a 503 it reads
// at most retryPeekBytes of the body and puts the bytes back, so the caller still sees it all.
func answerMayBeRepeated(req *http.Request, resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return true
	case http.StatusServiceUnavailable:
		if resp.Header.Get("Retry-After") == "" {
			return false
		}
	default:
		return false
	}
	code, msg := peekErrorBody(resp)
	if code == "MutationPartiallyApplied" {
		return false
	}
	if isSafeMethod(req.Method) {
		return true
	}
	// storage_unavailable is deliberately absent: for a mutation it can mean "commit outcome
	// unknown" (internal/core/storage_read_class.go, mutation_audit_tx.go), and a replay could
	// duplicate a grant or turn an applied delete into a 404.
	if code == codeOverloaded {
		return true
	}
	if code == "ServiceUnavailable" {
		return msg == msgAuthorizeUnavailable || msg == msgAuthenticationUnavailable
	}
	return false
}

// peekErrorBody returns the error code and message of a JSON error body, "" for anything
// else, and leaves resp.Body readable from the start.
func peekErrorBody(resp *http.Response) (code, msg string) {
	if resp.Body == nil {
		return "", ""
	}
	head, _ := io.ReadAll(io.LimitReader(resp.Body, retryPeekBytes))
	resp.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(head), resp.Body), closer: resp.Body}
	var b struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(head, &b) != nil {
		return "", ""
	}
	return b.Error, b.Message
}

type replayBody struct {
	io.Reader
	closer io.Closer
}

func (r *replayBody) Close() error { return r.closer.Close() }

// retryWait is how long to wait before retry attempt+1. ok is false when the answer names no
// usable wait and the status is one that requires it (503). Retry-After is a minimum; jitter
// only adds. A 429 without a usable header waits retryMinWait, doubling per attempt.
func retryWait(resp *http.Response, attempt int) (time.Duration, bool) {
	d, named := parseRetryAfter(resp.Header.Get("Retry-After"), retryNow())
	if !named {
		if resp.StatusCode != http.StatusTooManyRequests {
			return 0, false
		}
		d = retryMinWait << attempt
	}
	if d < retryMinWait {
		d = retryMinWait
	}
	if d > retryMaxWait {
		return d, true // over the bound: the caller refuses to wait and says so
	}
	// Jitter must not turn an allowed wait into a refused one: the server asked for d, and
	// d <= retryMaxWait is within bounds, so the jittered value is clamped to the bound.
	return min(retryJitter(d), retryMaxWait), true
}

// parseRetryAfter reads delta-seconds (1 to 9 digits) or an HTTP date. Anything else is not
// a named wait. A date in the past is a named wait of zero.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if len(v) <= 9 && strings.Trim(v, "0123456789") == "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, false
		}
		return time.Duration(n) * time.Second, true
	}
	at, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	if d := at.Sub(now); d > 0 {
		return d, true
	}
	return 0, true
}
