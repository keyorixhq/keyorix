package siem

// siem_hostile_fuzz_test.go: FuzzSIEMForwarderHostileEndpoint is the
// hostile-backend record-and-mutate target (rules:
// internal/fuzzutil/hostile/RULES.md) for the SIEM forwarder's spool replay.
//
// The decision under test: replay() removes a spooled audit event (the off-box
// backlog copy) once send() reports success. A spool entry must be dropped only
// after the provider ACKNOWLEDGED it (INV-SIEM-spool-drop-needs-ack), not on a
// bare status code (the ADR-133 defect class, issue #5598).
//
// READING: the acknowledged answer is the provider's DOCUMENTED success answer
// (owner-supplied data, vendor docs, see INV-SIEM-spool-drop-needs-ack):
//   - Splunk HEC: HTTP 200, {"text":"Success","code":0} (code 0 is what is judged).
//   - Datadog Logs intake: HTTP 202 (v2) / 200 (v1), body {} (the endpoint path
//     is operator-configured, so both statuses are acknowledgements).
//   - webhook: no documented body; any complete 2xx.
// The oracle (hostileSIEMAcked) is written from those facts, not copied from
// forwarder.go. A spool entry may only leave on an acknowledging exchange.
//
// What this target does NOT verify: any provider's real success body; the
// request shape beyond headers the harness sees; which event a given answer
// acknowledged (the oracle counts removals against acknowledging exchanges, it
// does not pair them); the forwarder's in-memory deliver()/retry path (only
// spool replay is driven); the spool size cap and drop-on-cap behaviour.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	hostileSIEMToken = "kx-hostile-siem-token-5a1c"
	hostileSIEMN     = 3 // spooled events per run
)

var hostileSIEMProviders = []Provider{ProviderSplunk, ProviderDatadog, ProviderWebhook}

// siemPristine is the documented success answer of provider (status, body).
func siemPristine(provider Provider) (int, string) {
	switch provider {
	case ProviderSplunk:
		return 200, `{"text":"Success","code":0}`
	case ProviderDatadog:
		return 202, `{}`
	default:
		return 200, `{"ok":true}`
	}
}

// hostileSIEMAcked is the oracle's acknowledgement rule, from the documented
// answers above. complete: the whole body was delivered to the client.
func hostileSIEMAcked(provider Provider, status int, body []byte, complete bool) bool {
	if !complete {
		return false
	}
	switch provider {
	case ProviderSplunk:
		var v struct {
			Code *float64 `json:"code"`
		}
		return status == 200 && json.Unmarshal(body, &v) == nil && v.Code != nil && *v.Code == 0
	case ProviderDatadog:
		var v map[string]any
		return (status == 200 || status == 202) && json.Unmarshal(body, &v) == nil && v != nil && len(v) == 0
	default:
		return status >= 200 && status <= 299
	}
}

// hostileSIEMDelivered reports whether the client received the whole answer of
// rec.
//
// Two semantics the next reader should not re-derive (issue #6435):
//   - 204 / no body: Complete=false on a 204 says the harness WROTE a broken body
//     framing or encoding, not that the client saw one. The client never reads a
//     204 body, so the answer it holds is whole and empty. The webhook rule (any
//     complete 2xx) acknowledges it and the forwarder may drop the event; Splunk and
//     Datadog need a 200/202 with a body and keep it. Counting it incomplete makes
//     the oracle report a drop that is really a delivery (O5/dropped-without-delivery).
//   - cl-too-short: the declared Content-Length is shorter than the written body.
//     On a non-204 status with a content-encoding the client's decoder hits the end
//     of the short frame and fails, so the exchange is incomplete and must keep its
//     spool entry; without an encoding (or with an unknown label) the client reads a
//     self-consistent shorter body (Seen is that prefix) and the harness keeps
//     Complete, so the acknowledgement rule judges the shorter body. On a 204 the
//     Content-Length is ignored, so it never makes the answer incomplete.
//
// The harness marks an exchange incomplete whenever a body-framing fault,
// frame or content-encoding fired, but a 204 has no body by definition and
// net/http never reads one:
//   - fixLength returns 0 for a 204 once the duplicate Content-Length check has
//     passed, so a single Content-Length that is too long (cl-too-long) or too
//     short (cl-too-short) is ignored;
//   - readTransfer gives a chunked 204 NoBody, so every chunked frame, well-formed
//     or broken (chunk-bad-size, chunk-huge-size, chunk-unterminated, te-and-cl,
//     the giant chunk extension and trailer), is never parsed;
//   - the transport wraps only a non-empty body in its gzip reader, so the
//     encodings the harness marks incomplete (gzip-bomb, gzip-corrupt,
//     gzip-label-raw) have nothing to inflate.
//
// A fault that fires after the headers (rst-after-headers, rst-mid-body,
// close-after-headers) therefore still leaves the client a whole, empty 204, as
// do a frame or an encoding without a fault (issue #6435: gzip-corrupt +
// cl-too-short). slow-drip answers with its own well-formed Content-Length framing
// and never writes the frame, so only the encoding can have made it incomplete.
// Not whole: dup-cl without a fault, on any status (net/http rejects conflicting
// Content-Length values before it looks at the status; the harness records it as
// incomplete on every status, so Complete=false already answers it except on a 204,
// where the dup-cl exclusion below is what keeps it out), faults that stop the
// headers (hang, garbage, tls-alert, accept-close, partial-headers-hang), and any
// other status.
func hostileSIEMDelivered(rec hostile.Served, p hostile.Program) bool {
	if rec.Complete {
		return true
	}
	if !rec.Active || rec.Status != 204 || rec.Redirect != 0 {
		return false
	}
	switch {
	case p.Fault >= 1 && p.Fault <= 3: // faults[0..2], hostile/program.go
		return true
	case p.Fault == 5: // slow-drip
		return p.Enc > 0
	case p.Fault == 0:
		return (p.Enc > 0 || p.Frame > 0) && p.Frame != hostileFrameDupCL
	}
	return false
}

// hostileFrameDupCL is the 1-based hostile.Program frame index of dup-cl
// (frames[3], hostile/program.go).
const hostileFrameDupCL = 4

func siemHostileRoutes(provider Provider) []hostile.Route {
	st, body := siemPristine(provider)
	return []hostile.Route{{
		Name: "ingest", Method: "POST", Prefix: "/",
		Valid: func(int, *http.Request) hostile.Resp {
			return hostile.Resp{Status: st, CT: "application/json", Body: []byte(body)}
		},
	}}
}

// runSIEMHostile spools hostileSIEMN events, replays them once against the
// hostile endpoint through the real send() and applies the oracles.
func runSIEMHostile(provider Provider, p hostile.Program, known []hostile.Known) *hostile.Harness {
	h := hostile.New(hostile.Config{
		Routes: siemHostileRoutes(provider), Program: p,
		// The forwarder follows same-host redirects (refuseRedirect), up to maxRedirectHops
		// requests per event; replay makes one send per event.
		AllowRedirect:  true,
		RequestCeiling: hostileSIEMN * maxRedirectHops,
		Credentials:    []string{hostileSIEMToken},
		Known:          known,
	})
	dir, err := os.MkdirTemp("", "siem-hostile-")
	if err != nil {
		h.Violate("HARNESS: tempdir: %v", err)
		return h
	}
	defer func() { _ = os.RemoveAll(dir) }()

	var before [][]byte
	var after [][]byte
	runErr := h.Run("siem.spool.replay", func(ctx context.Context) error {
		f, ferr := newForwarder(Config{
			Enabled: true, Provider: provider, Endpoint: h.URL(), Token: hostileSIEMToken,
			SpoolDir: dir,
		}, time.Millisecond)
		if ferr != nil {
			return ferr
		}
		// A hang fault must end inside the harness deadline slack: shorten the client timeout
		// (the production value is 5 s per event).
		f.client.Timeout = 250 * time.Millisecond
		f.spool.close() // stop the background replay loop; this test drives replay() itself
		defer func() {
			f.closeOnce.Do(func() { close(f.closing); close(f.queue) })
			f.wg.Wait()
		}()
		tr := true
		for i := 1; i <= hostileSIEMN; i++ {
			f.spool.add(&models.AuditEvent{ID: uint(i), EventType: "secret.read", Success: &tr, Description: "hostile-spool-" + strconv.Itoa(i)})
		}
		raw, _ := os.ReadFile(f.spool.path)
		before = scanSpoolLines(raw)
		f.spool.replay()
		raw, _ = os.ReadFile(f.spool.path)
		after = scanSpoolLines(raw)
		return nil
	})
	if runErr != nil {
		h.Violate("HARNESS: replay driver failed: %v", runErr)
		return h
	}

	removed := len(before) - len(after)
	// Every retained line must be one of the spooled lines, unchanged.
	for _, l := range after {
		found := false
		for _, b := range before {
			if string(b) == string(l) {
				found = true
			}
		}
		if !found {
			h.Violate("O5/spool-line-altered: a retained spool line is not one of the spooled lines")
		}
	}
	var delivered, acked int
	for _, rec := range h.Served("ingest") {
		whole := hostileSIEMDelivered(rec, p)
		if rec.Redirect != 0 || !whole || rec.Status < 200 || rec.Status > 299 {
			continue
		}
		delivered++
		if hostileSIEMAcked(provider, rec.Status, rec.Seen, whole) {
			acked++
		}
	}
	if p.Pristine() && (removed != hostileSIEMN || acked != hostileSIEMN) {
		h.Violate("O6 LIVENESS: pristine endpoint: %d of %d events left the spool, %d acknowledged exchanges", removed, hostileSIEMN, acked)
	}
	switch {
	case removed > delivered:
		h.Violate("O5/dropped-without-delivery: %d spool entries removed but only %d exchanges were complete 2xx answers", removed, delivered)
	case removed > acked:
		h.Violate("O5/unacknowledged-2xx-dropped: %d spool entries removed but only %d complete 2xx answers were the acknowledged answer", removed, acked)
	}
	return h
}

func FuzzSIEMForwarderHostileEndpoint(f *testing.F) {
	f.Add([]byte{0})
	for pi := range hostileSIEMProviders {
		f.Add(append([]byte{byte(pi)}, hostile.Encode(hostile.Program{})...))
	}
	for _, p := range []hostile.Program{
		{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 0}}},         // ack field removed
		{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 6, A: 0, B: 14}}},  // ack field -> canary string
		{Route: 0, Occ: 1, CT: 2},                                      // other content type
		{Route: 0, Occ: 1, Trunc: 1},                                   // empty body
		{Route: 0, Occ: 1, Trunc: 20},                                  // body cut short
		{Route: 0, Occ: 1, Status: 13}, {Route: 0, Occ: 1, Status: 18}, // 404, 503
		{Route: 0, Occ: 1, Status: 5}, {Route: 0, Occ: 1, Status: 2}, // 206, 201
		{Route: 0, Occ: 1, Redir: 1}, {Route: 0, Occ: 1, Redir: 3}, // redirects (cross-host, same-origin once)
		{Route: 0, Occ: 1, Frame: 3}, {Route: 0, Occ: 1, Fault: 2}, {Route: 0, Occ: 1, Enc: 2},
		{Route: 0, Occ: 0, Ops: []hostile.Op{{Code: 8, A: 9, B: 7}}}, // first event only, huge value
		{Route: 0, Occ: 1, Status: 4, Fault: 1},                      // 204 + body fault after headers: whole empty answer
		{Route: 0, Occ: 1, Status: 4, Fault: 2}, {Route: 0, Occ: 1, Status: 4, Fault: 3},
		{Route: 0, Occ: 1, Status: 4, Enc: 2}, {Route: 0, Occ: 1, Status: 4, Enc: 3}, // 204 + encoding the harness marks incomplete
		{Route: 0, Occ: 1, Status: 4, Enc: 5},
		{Route: 48, Occ: 0, Status: 4, Enc: 2, Frame: 8}, // CI-found: gzip-bomb + te-and-cl on a 204
		{Route: 48, Occ: 0, Status: 4, Enc: 3, Frame: 9}, // CI-found: gzip-corrupt + close-delimited on a 204
		{Route: 48, Occ: 0, Status: 4, Enc: 3, Frame: 2}, {Route: 48, Occ: 0, Status: 4, Enc: 3, Frame: 4},
		{Route: 48, Occ: 0, Status: 4, Enc: 3, Frame: 10}, {Route: 48, Occ: 0, Status: 4, Enc: 3, Frame: 11},
		{Route: 48, Occ: 0, Status: 4, Enc: 3, Frame: 12},
		{Route: 48, Occ: 0, Status: 4, Enc: 5, Fault: 5},           // CI-found: gzip-label-raw + slow-drip on a 204
		{Route: 48, Occ: 0, Status: 4, Enc: 2, Fault: 5, Frame: 1}, // slow-drip ignores the frame
	} {
		for pi := range hostileSIEMProviders {
			f.Add(append([]byte{byte(pi)}, hostile.Encode(p)...))
		}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		prov := hostileSIEMProviders[0]
		if len(in) > 0 {
			prov = hostileSIEMProviders[int(in[0])%len(hostileSIEMProviders)]
			in = in[1:]
		}
		prog := hostile.Decode(in)
		h := runSIEMHostile(prov, prog, nil)
		defer h.Close()
		h.Finish(t.Fatalf)
	})
}

// TestSIEMHostileDeliveredRule pins hostileSIEMDelivered: only an active, unredirected 204 counts
// as whole despite Complete=false, and only when a post-header fault, a frame other than dup-cl or
// an encoding is what the harness marked incomplete.
func TestSIEMHostileDeliveredRule(t *testing.T) {
	rec := func(status int, complete bool) hostile.Served {
		return hostile.Served{Active: true, Status: status, Complete: complete}
	}
	for _, c := range []struct {
		name string
		rec  hostile.Served
		p    hostile.Program
		want bool
	}{
		{"complete", rec(200, true), hostile.Program{}, true},
		{"204 rst-after-headers", rec(204, false), hostile.Program{Fault: 1}, true},
		{"204 rst-mid-body", rec(204, false), hostile.Program{Fault: 2}, true},
		{"204 close-after-headers", rec(204, false), hostile.Program{Fault: 3}, true},
		{"204 gzip-bomb encoding", rec(204, false), hostile.Program{Enc: 2}, true},
		{"204 gzip-corrupt encoding", rec(204, false), hostile.Program{Enc: 3}, true},
		{"204 gzip-label-raw encoding", rec(204, false), hostile.Program{Enc: 5}, true},
		{"204 gzip-bomb encoding + te-and-cl frame", rec(204, false), hostile.Program{Enc: 2, Frame: 8}, true},
		{"204 gzip-corrupt encoding + close-delimited frame", rec(204, false), hostile.Program{Enc: 3, Frame: 9}, true},
		{"204 gzip-bomb encoding + cl-too-long frame", rec(204, false), hostile.Program{Enc: 2, Frame: 1}, true},
		{"204 gzip-corrupt encoding + cl-too-short frame (#6435)", rec(204, false), hostile.Program{Enc: 3, Frame: 3}, true},
		{"204 chunk-bad-size frame, no encoding", rec(204, false), hostile.Program{Frame: 5}, true},
		{"204 dup-cl frame, no encoding", rec(204, false), hostile.Program{Frame: 4}, false},
		{"200 dup-cl frame", rec(200, false), hostile.Program{Frame: 4}, false},
		{"200 dup-cl frame under slow-drip (frame not written)", rec(200, true), hostile.Program{Frame: 4, Fault: 5}, true},
		{"200 gzip-corrupt encoding + cl-too-short frame", rec(200, false), hostile.Program{Enc: 3, Frame: 3}, false},
		{"202 cl-too-short frame + gzip", rec(202, false), hostile.Program{Enc: 1, Frame: 3}, false},
		{"204 inactive exchange", hostile.Served{Status: 204}, hostile.Program{Enc: 3, Frame: 3}, false},
		{"204 gzip-corrupt encoding + dup-cl frame", rec(204, false), hostile.Program{Enc: 3, Frame: 4}, false},
		{"204 gzip-label-raw encoding + slow-drip", rec(204, false), hostile.Program{Enc: 5, Fault: 5}, true},
		{"204 gzip-bomb encoding + slow-drip + frame", rec(204, false), hostile.Program{Enc: 2, Fault: 5, Frame: 1}, true},
		{"204 slow-drip without encoding", rec(204, false), hostile.Program{Fault: 5}, false},
		{"204 encoding + hang", rec(204, false), hostile.Program{Enc: 2, Fault: 4}, false},
		{"200 gzip-bomb encoding", rec(200, false), hostile.Program{Enc: 2}, false},
		{"204 hang", rec(204, false), hostile.Program{Fault: 4}, false},
		{"204 garbage", rec(0, false), hostile.Program{Fault: 6}, false},
		{"204 cl-too-long frame, no fault", rec(204, false), hostile.Program{Frame: 1}, true},
		{"204 chunk-huge-size frame, no fault", rec(204, false), hostile.Program{Frame: 6}, true},
		{"204 chunk-unterminated frame, no fault", rec(204, false), hostile.Program{Frame: 7}, true},
		{"204 cl-too-long frame + hang", rec(204, false), hostile.Program{Frame: 1, Fault: 4}, false},
		{"204 cl-too-long frame + redirect", hostile.Served{Active: true, Status: 204, Redirect: 1}, hostile.Program{Frame: 1, Redir: 1}, false},
		{"200 cl-too-long frame", rec(200, false), hostile.Program{Frame: 1}, false},
		{"200 rst-mid-body", rec(200, false), hostile.Program{Fault: 2}, false},
		{"202 rst-mid-body", rec(202, false), hostile.Program{Fault: 2}, false},
	} {
		if got := hostileSIEMDelivered(c.rec, c.p); got != c.want {
			t.Errorf("%s: delivered=%v, want %v", c.name, got, c.want)
		}
	}
}

// TestSIEMHostilePristineDrainsSpool is the liveness control (O6) as an
// ordinary test, so a broken harness fails in `go test` without fuzzing.
func TestSIEMHostilePristineDrainsSpool(t *testing.T) {
	for _, prov := range hostileSIEMProviders {
		t.Run(string(prov), func(t *testing.T) {
			h := runSIEMHostile(prov, hostile.Program{}, nil)
			defer h.Close()
			if vs := h.Evaluate(); len(vs) != 0 {
				t.Fatalf("pristine run reported violations: %v", vs)
			}
		})
	}
}

// TestSIEMSendRedirectedAnswerIsJudgedByTheSameRule: a same-host redirect is
// followed (refuseRedirect), and the answer that ends the chain goes through the
// same acknowledgement rule as a direct answer. A login page (200, HTML) behind a
// redirect is not an acknowledgement; the documented answer behind one is.
func TestSIEMSendRedirectedAnswerIsJudgedByTheSameRule(t *testing.T) {
	for _, prov := range hostileSIEMProviders {
		for _, tc := range []struct {
			name    string
			code    int
			body    string
			wantErr bool
		}{
			{"login-page", 200, "<html>login</html>", prov != ProviderWebhook},
			{"documented-answer", func() int { s, _ := siemPristine(prov); return s }(), func() string { _, b := siemPristine(prov); return b }(), false},
		} {
			t.Run(string(prov)+"/"+tc.name, func(t *testing.T) {
				mux := http.NewServeMux()
				mux.HandleFunc("/in", func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, "/landing", http.StatusTemporaryRedirect)
				})
				mux.HandleFunc("/landing", func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tc.code)
					_, _ = w.Write([]byte(tc.body))
				})
				srv := httptest.NewServer(mux)
				defer srv.Close()
				f, err := newForwarder(Config{Enabled: true, Provider: prov, Endpoint: srv.URL + "/in", Token: hostileSIEMToken}, time.Millisecond)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				retryable, serr := f.send(context.Background(), &models.AuditEvent{ID: 1, EventType: "secret.read"})
				if (serr != nil) != tc.wantErr {
					t.Fatalf("err=%v, want error=%v", serr, tc.wantErr)
				}
				if tc.wantErr && !retryable {
					t.Fatalf("a non-acknowledged 2xx must be retryable")
				}
			})
		}
	}
}

// TestSIEMSendAcknowledgementRules pins the per-provider rule table with shapes
// of the answer (status, body). It does not read any real provider.
func TestSIEMSendAcknowledgementRules(t *testing.T) {
	cases := []struct {
		prov   Provider
		status int
		body   string
		ok     bool
	}{
		{ProviderSplunk, 200, `{"text":"Success","code":0}`, true},
		{ProviderSplunk, 200, `{"code":0}`, true},
		{ProviderSplunk, 200, `{"text":"No data","code":5}`, false},
		{ProviderSplunk, 200, `{"code":"0"}`, false},
		{ProviderSplunk, 200, `{"code":null}`, false},
		{ProviderSplunk, 200, `{"text":"Success"}`, false},
		{ProviderSplunk, 200, ``, false},
		{ProviderSplunk, 200, `[0]`, false},
		// Duplicate "code" with a non-number value: not an acknowledgement,
		// although a last-key-wins map decode reads 0.
		{ProviderSplunk, 200, `{"text":"Success","code":"x","code":0}`, false},
		{ProviderSplunk, 200, `{"code":0,"code":{}}`, false},
		{ProviderSplunk, 202, `{"text":"Success","code":0}`, false},
		{ProviderSplunk, 206, `{"text":"Success","code":0}`, false},
		{ProviderDatadog, 202, `{}`, true},
		{ProviderDatadog, 200, ` {} `, true},
		{ProviderDatadog, 202, ``, false},
		{ProviderDatadog, 202, `null`, false},
		{ProviderDatadog, 202, `{"errors":[]}`, false},
		{ProviderDatadog, 201, `{}`, false},
		{ProviderDatadog, 206, `{}`, false},
		{ProviderWebhook, 200, ``, true},
		{ProviderWebhook, 204, ``, true},
		{ProviderWebhook, 202, `<html>`, true},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		f, err := newForwarder(Config{Enabled: true, Provider: c.prov, Endpoint: srv.URL, Token: hostileSIEMToken}, time.Millisecond)
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		_, serr := f.send(context.Background(), &models.AuditEvent{ID: 1, EventType: "secret.read"})
		if (serr == nil) != c.ok {
			t.Errorf("%s %d %q: err=%v, want ok=%v", c.prov, c.status, c.body, serr, c.ok)
		}
		if serr != nil && strings.Contains(serr.Error(), c.body) && c.body != "" {
			t.Errorf("%s: answer body echoed into the error", c.prov)
		}
		f.Close()
		srv.Close()
	}
}

// TestSIEMSendTruncatedAnswerIsRetryable: a Content-Length longer than the bytes
// delivered (connection closed early) is not an acknowledgement for any provider,
// the webhook included.
func TestSIEMSendTruncatedAnswerIsRetryable(t *testing.T) {
	for _, prov := range hostileSIEMProviders {
		t.Run(string(prov), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"code":0`))
			}))
			defer srv.Close()
			f, err := newForwarder(Config{Enabled: true, Provider: prov, Endpoint: srv.URL, Token: hostileSIEMToken}, time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			retryable, serr := f.send(context.Background(), &models.AuditEvent{ID: 1, EventType: "secret.read"})
			if serr == nil || !retryable {
				t.Fatalf("truncated answer: retryable=%v err=%v, want retryable failure", retryable, serr)
			}
		})
	}
}
