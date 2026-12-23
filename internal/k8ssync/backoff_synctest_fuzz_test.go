package k8ssync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/testutil/synctestfuzz"
)

// FuzzDoWithBackoffSchedule is a virtual-time harness (SYNCTEST-HARNESS-1,
// docs/fuzzing/synctest-virtual-time.md) for the 429 retry loop. Each input
// decodes to a schedule: queue scripted responses (429 with one of several
// Retry-After forms, 200, 503), then issue a request with a method and an
// optional context deadline, with a bounded virtual-time advance after each
// step. It runs inside a testing/synctest bubble with sleep=nil, so the real
// sleepCtx timer and the real context deadline run on the fake clock: the gap
// between two attempts is exactly the wait doWithBackoff chose, measured to
// the nanosecond, at no real-time cost. The fake transport does no I/O.
//
// backoff_test.go passes a recording sleep and never runs the real timer or a
// real deadline; these oracles hold against an independent model of the
// documented policy:
//
//   - at most 5 attempts; a non-idempotent method (POST, PUT) is sent once;
//     the loop stops at the first non-429 and returns that response;
//   - the gap after a 429 lies in [clamp(w), clamp(w + w/4)], where w is the
//     Retry-After (whole seconds that fit 32 bits, or an HTTP date, never
//     negative) or else 500ms doubling per retry, and clamp floors at 100ms
//     and caps at 30s;
//   - a context deadline that ends a wait returns DeadlineExceeded exactly at
//     the deadline (monotonic: no attempt is sent after it);
//   - idempotency: the same script replayed gives the same attempt count and
//     outcome (the jitter only moves the gaps inside their range);
//   - no goroutine leak or deadlock (synctest; synctestfuzz.Run's watchdog).
//
// New and unmeasured: declared at low priority in targets.d until the
// pre-registered pve01 comparison (docs/fuzzing/synctest-preregistration.md)
// has run.
func FuzzDoWithBackoffSchedule(f *testing.F) {
	for _, s := range backoffSchedSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		steps := synctestfuzz.Decode(data, boOpCount, boMaxSteps, boAdvances)
		synctestfuzz.Run(t, func(t *testing.T) {
			if err := runBackoffSchedule(steps, nil); err != nil {
				t.Fatal(err)
			}
		})
	})
}

const (
	boOp429 = iota
	boOpOK
	boOp503
	boOpRequest
	boOpCount

	boMaxSteps = 32

	// The documented policy, restated so the model does not read the code.
	boMaxAttempts = 5
	boFloor       = 100 * time.Millisecond
	boCap         = 30 * time.Second
	boBase        = 500 * time.Millisecond
)

var boAdvances = []time.Duration{0, time.Nanosecond, 100 * time.Millisecond, time.Second, 30 * time.Second, time.Minute}

// boRetryAfter are the Retry-After forms a scripted 429 can carry. A value
// starting with "date" is an HTTP date that many seconds from the response.
var boRetryAfter = []string{"", "0", "1", "5", "29", "30", "31", "  3  ", "-1", "abc", "4294967295", "4294967296", "date+2", "date+45", "date-10", "1.5"}

var boMethods = []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut}

var boDeadlines = []time.Duration{0, 50 * time.Millisecond, time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute}

type boResp struct {
	status int
	ra     string // Retry-After form, 429 only
}

type boAttempt struct {
	at     time.Time
	resp   boResp
	header string // the Retry-After actually sent
}

// boTransport serves the scripted responses in order (200 once they run out)
// and records each attempt's virtual time. A request whose context is already
// done is refused, as a real transport would.
type boTransport struct {
	mu       sync.Mutex
	script   []boResp
	attempts []boAttempt
}

func (rt *boTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	r := boResp{status: http.StatusOK}
	if n := len(rt.attempts); n < len(rt.script) {
		r = rt.script[n]
	}
	now := time.Now()
	h := http.Header{}
	sent := ""
	if r.status == http.StatusTooManyRequests && r.ra != "" {
		sent = r.ra
		if rest, ok := strings.CutPrefix(r.ra, "date"); ok {
			secs, _ := strconv.Atoi(rest)
			sent = now.Add(time.Duration(secs) * time.Second).UTC().Format(http.TimeFormat)
		}
		h.Set("Retry-After", sent)
	}
	rt.attempts = append(rt.attempts, boAttempt{at: now, resp: r, header: sent})
	return &http.Response{StatusCode: r.status, Header: h, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
}

func boClamp(d time.Duration) time.Duration { return min(max(d, boFloor), boCap) }

// boModelBase is the wait a 429 asks for before jitter, from the header text
// and the moment the response was produced.
func boModelBase(header string, at time.Time, retry int) time.Duration {
	v := strings.TrimSpace(header)
	if v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			return time.Duration(n) * time.Second
		}
		if t, err := http.ParseTime(v); err == nil {
			return max(t.Sub(at), 0)
		}
	}
	return boBase << min(retry-1, 10)
}

type boOutcome struct {
	attempts int
	status   int
	err      error
}

// runBackoffOnce issues one request against script and checks every oracle
// except replay idempotency. sleep is passed to doWithBackoff (nil in the
// harness; the planted variant passes a defective one).
func runBackoffOnce(script []boResp, method string, deadline time.Duration, sleep func(context.Context, time.Duration) error) (boOutcome, error) {
	ctx := context.Background()
	var deadlineAt time.Time
	if deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, deadline)
		defer cancel()
		deadlineAt, _ = ctx.Deadline()
	}
	rt := &boTransport{script: script}
	req, err := http.NewRequestWithContext(ctx, method, "http://keyorix.test/v1/secrets", nil)
	if err != nil {
		return boOutcome{}, err
	}
	resp, err := doWithBackoff(ctx, &http.Client{Transport: rt}, req, sleep)
	returned := time.Now()
	out := boOutcome{attempts: len(rt.attempts), err: err}
	if resp != nil {
		out.status = resp.StatusCode
		_ = resp.Body.Close()
	}
	idem := method == http.MethodGet || method == http.MethodHead

	if out.attempts > boMaxAttempts {
		return out, fmt.Errorf("%s: %d attempts, above the cap of %d", method, out.attempts, boMaxAttempts)
	}
	if !idem && out.attempts > 1 {
		return out, fmt.Errorf("%s was sent %d times: a non-idempotent request was retried", method, out.attempts)
	}
	for i, a := range rt.attempts {
		if !deadlineAt.IsZero() && a.at.After(deadlineAt) {
			return out, fmt.Errorf("attempt %d sent at %s, after the deadline %s", i+1, a.at.UTC(), deadlineAt.UTC())
		}
		if i > 0 && rt.attempts[i-1].resp.status != http.StatusTooManyRequests {
			return out, fmt.Errorf("attempt %d sent after a %d: only a 429 is retried", i+1, rt.attempts[i-1].resp.status)
		}
		if i == 0 {
			continue
		}
		prev := rt.attempts[i-1]
		w := boModelBase(prev.header, prev.at, i)
		lo, hi := boClamp(w), boClamp(w+w/4)
		if gap := a.at.Sub(prev.at); gap < lo || gap > hi {
			return out, fmt.Errorf("gap before attempt %d is %s, outside [%s, %s] (Retry-After %q, retry %d)", i+1, gap, lo, hi, prev.header, i)
		}
	}

	if err != nil {
		if !errors.Is(err, context.DeadlineExceeded) || deadlineAt.IsZero() {
			return out, fmt.Errorf("%s returned %v; only a context deadline may end the loop with an error here", method, err)
		}
		if !returned.Equal(deadlineAt) {
			return out, fmt.Errorf("deadline error returned at %s, not at the deadline %s", returned.UTC(), deadlineAt.UTC())
		}
		if out.attempts == 0 {
			return out, nil // refused before the first send (deadline already over)
		}
		last := rt.attempts[out.attempts-1]
		if last.resp.status != http.StatusTooManyRequests || !idem || out.attempts >= boMaxAttempts {
			return out, fmt.Errorf("deadline error after a final response (%d, attempt %d): the loop should have returned it", last.resp.status, out.attempts)
		}
		w := boModelBase(last.header, last.at, out.attempts)
		if over := deadlineAt.Sub(last.at); over > boClamp(w+w/4) {
			return out, fmt.Errorf("the deadline %s after the last attempt ended a wait of at most %s", over, boClamp(w+w/4))
		}
		return out, nil
	}
	if out.attempts == 0 || resp == nil {
		return out, fmt.Errorf("%s returned no response and no error", method)
	}
	last := rt.attempts[out.attempts-1]
	if out.status != last.resp.status {
		return out, fmt.Errorf("returned status %d, but the last attempt got %d", out.status, last.resp.status)
	}
	if last.resp.status == http.StatusTooManyRequests && idem && out.attempts < boMaxAttempts {
		return out, fmt.Errorf("returned a 429 after %d attempts with retries left", out.attempts)
	}
	return out, nil
}

// runBackoffSchedule runs one schedule and returns the first oracle
// violation. It must run inside a bubble.
func runBackoffSchedule(steps []synctestfuzz.Step, sleep func(context.Context, time.Duration) error) error {
	var script []boResp
	issue := func(si int, arg byte) error {
		method := boMethods[int(arg)%len(boMethods)]
		deadline := boDeadlines[int(arg>>2)%len(boDeadlines)]
		first, err := runBackoffOnce(script, method, deadline, sleep)
		if err != nil {
			return fmt.Errorf("step %d (%s, deadline %s, script %v): %w", si, method, deadline, script, err)
		}
		if deadline == 0 { // replay: same script, same count and outcome
			again, err := runBackoffOnce(script, method, 0, sleep)
			if err != nil {
				return fmt.Errorf("step %d replay: %w", si, err)
			}
			if again.attempts != first.attempts || again.status != first.status {
				return fmt.Errorf("step %d: replay gave %d attempts / %d, first run %d / %d", si, again.attempts, again.status, first.attempts, first.status)
			}
		}
		script = script[:0]
		return nil
	}
	for si, s := range steps {
		switch s.Op {
		case boOp429:
			script = append(script, boResp{status: http.StatusTooManyRequests, ra: boRetryAfter[int(s.Arg)%len(boRetryAfter)]})
		case boOpOK:
			script = append(script, boResp{status: http.StatusOK})
		case boOp503:
			script = append(script, boResp{status: http.StatusServiceUnavailable})
		case boOpRequest:
			if err := issue(si, s.Arg); err != nil {
				return err
			}
		}
		time.Sleep(s.Advance)
	}
	if len(script) > 0 {
		return issue(len(steps), 0)
	}
	return nil
}

// backoffSchedSeeds restates backoff_test.go's scenarios as schedules: each
// triple is (op, arg, advance index). For a request, arg's low two bits pick
// the method (GET, HEAD, POST, PUT) and arg>>2 the deadline (none, 50ms, 1s,
// 5s, 30s, 2m). For a 429, arg picks the Retry-After form.
func backoffSchedSeeds() [][]byte {
	const (
		raNone, raZero, raOne, raFive, ra29, ra30, ra31, raSpaced, raNeg, raJunk, raMaxU32, raOverU32, raDate2, raDate45, raDatePast, raFrac = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
		get, head, post, put                                                                                                                 = 0, 1, 2, 3
		dlNone, dl50ms, dl1s, dl5s, dl30s, dl2m                                                                                              = 0, 1 << 2, 2 << 2, 3 << 2, 4 << 2, 5 << 2
	)
	r429 := func(ra byte) [3]byte { return [3]byte{boOp429, ra, 0} }
	return [][]byte{
		// TestDoWithBackoffBoundedAttempts: always 429, five tries, the last 429 returned.
		synctestfuzz.Seed(r429(raNone), r429(raNone), r429(raNone), r429(raNone), r429(raNone), r429(raNone), [3]byte{boOpRequest, get | dlNone, 0}),
		// TestDoWithBackoffOnlyRetries429: a 503 is returned at once; a POST is never retried.
		synctestfuzz.Seed(r429(raOne), [3]byte{boOp503, 0, 0}, [3]byte{boOpRequest, get, 3}, r429(raOne), [3]byte{boOpRequest, post, 0}, r429(raZero), [3]byte{boOpRequest, put, 0}),
		// TestDoWithBackoffContext: a deadline shorter than the Retry-After ends the wait.
		synctestfuzz.Seed(r429(raFive), [3]byte{boOpRequest, get | dl1s, 0}, r429(raFive), r429(raOne), [3]byte{boOpRequest, head | dl5s, 0}),
		// TestRetryAfterWait / TestBackoffWaitBounds: every header form, floor and cap.
		synctestfuzz.Seed(r429(raZero), r429(ra29), r429(ra31), r429(raSpaced), [3]byte{boOpRequest, get, 1}, r429(raNeg), r429(raJunk), r429(raFrac), r429(raMaxU32), [3]byte{boOpRequest, get | dl2m, 1}),
		synctestfuzz.Seed(r429(raDate2), r429(raDate45), r429(raDatePast), r429(raOverU32), [3]byte{boOpRequest, head, 2}, r429(ra30), [3]byte{boOpOK, 0, 0}, [3]byte{boOpRequest, get | dl30s, 0}),
		// Deadline on the floor: Retry-After 0 waits 100ms, beyond a 50ms deadline.
		synctestfuzz.Seed(r429(raZero), [3]byte{boOpRequest, get | dl50ms, 0}, r429(raZero), [3]byte{boOpRequest, get, 0}),
	}
}
