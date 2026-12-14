package http

// openapi_stateful_serverlog_test.go pins the diagnostic the strict no-5xx oracle of
// FuzzOpenAPIStateful relies on (#4786): the handler's own log line, the only place an
// Internal answer names its cause, is captured per request and handed to the failure
// message, and the process-wide logger is put back afterwards.

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestOsExec_CapturesServerLogAndRestoresLogger(t *testing.T) {
	var outer bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&outer)
	t.Cleanup(func() { log.SetOutput(prev) })

	w := &osWorld{router: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		log.Printf("Error sharing secret 2: some storage cause")
		rw.WriteHeader(http.StatusInternalServerError)
	})}

	rec := osExec(w, httptest.NewRequest(http.MethodPost, "/api/v1/secrets/2/share", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if !strings.Contains(osLastServerLog, "Error sharing secret 2: some storage cause") {
		t.Fatalf("osLastServerLog = %q, want the handler's log line", osLastServerLog)
	}
	if outer.Len() != 0 {
		t.Fatalf("the request's log line leaked to the outer logger: %q", outer.String())
	}

	log.Printf("after")
	if !strings.Contains(outer.String(), "after") {
		t.Fatalf("the outer logger was not restored after osExec: %q", outer.String())
	}

	quiet := &osWorld{router: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })}
	osExec(quiet, httptest.NewRequest(http.MethodGet, "/quiet", nil))
	if osLastServerLog != "" {
		t.Fatalf("a later request must replace the capture, not append to it: %q", osLastServerLog)
	}
}

// TestOsExec_CaptureSinkIsSafeForConcurrentWriters pins the cause of the merge-queue flake
// of TestOpenAPISwarmReachProfile (#4855). While osExec holds the process-wide logger on
// its capture sink, two kinds of writer reach that sink at once: a background goroutine
// left behind by an earlier test in the package (a core's last-used flush timer retrying
// against a closed database) calls log.Printf, which serialises on the std logger's own
// mutex, and the router's access-log writer writes to log.Writer() directly, bypassing
// that mutex. A bare bytes.Buffer sink made those two writes a data race, and the race
// detector blames whichever test is running at that moment.
//
// The handler reproduces both paths against osExec's real sink. Under -race an
// unsynchronised sink fails this test every run, not once in a few hundred; without
// -race the line count below still catches the lost writes.
func TestOsExec_CaptureSinkIsSafeForConcurrentWriters(t *testing.T) {
	prev := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prev) })

	const background, perWriter = 4, 300
	w := &osWorld{router: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		var wg sync.WaitGroup
		for range background {
			wg.Go(func() {
				for range perWriter {
					log.Printf("background flush line\n")
				}
			})
		}
		for range perWriter {
			// What accessLogWriter.Print does: write the sink it read from log.Writer()
			// without taking the std logger's mutex.
			_, _ = log.Writer().Write([]byte("direct access log line\n"))
		}
		wg.Wait()
		rw.WriteHeader(http.StatusOK)
	})}

	osExec(w, httptest.NewRequest(http.MethodGet, "/concurrent", nil))

	// Count only this test's own lines: the sink is the process-wide logger, so a stray
	// line from a goroutine an earlier test left behind can land in it too, and an
	// exact count of every newline would flake on that line, not on a lost write.
	want := (background + 1) * perWriter
	got := strings.Count(osLastServerLog, "background flush line\n") +
		strings.Count(osLastServerLog, "direct access log line\n")
	if got != want {
		t.Fatalf("captured %d log lines, want %d: concurrent writes to the capture sink were lost", got, want)
	}
}
