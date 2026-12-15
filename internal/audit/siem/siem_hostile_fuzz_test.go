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
// PROVISIONAL READING (TODO-CITATION): the repo documents no provider's success
// answer body (neither Splunk HEC, Datadog Logs intake nor the generic webhook:
// every in-repo test double answers an empty 200/202). The target therefore
// takes ONE stated reading for all three providers: the acknowledged answer is
// the pristine answer below, byte for byte. That reading is a placeholder, not
// a provider contract. Production still accepts any complete 2xx, so every run
// that drains the spool on a 2xx other than the pristine answer is reported as
// O5/unacknowledged-2xx-dropped and listed in siemKnown (HK-SIEM-ANY-2XX).
// When a citation for a provider lands, the fix is a strict body check in send()
// for that provider and the entry is deleted (its reproducer goes red).
//
// What this target does NOT verify: any provider's real success body; the
// request shape beyond headers the harness sees; which event a given answer
// acknowledged (the oracle counts removals against acknowledging exchanges, it
// does not pair them); the forwarder's in-memory deliver()/retry path (only
// spool replay is driven); the spool size cap and drop-on-cap behaviour.

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	hostileSIEMToken = "kx-hostile-siem-token-5a1c"
	// hostileSIEMAck is the placeholder acknowledgement (see TODO-CITATION above).
	hostileSIEMAck = `{"ack":true}`
	hostileSIEMN   = 3 // spooled events per run
)

var hostileSIEMProviders = []Provider{ProviderSplunk, ProviderDatadog, ProviderWebhook}

func siemHostileRoutes() []hostile.Route {
	return []hostile.Route{{
		Name: "ingest", Method: "POST", Prefix: "/",
		Valid: func(int, *http.Request) hostile.Resp {
			return hostile.Resp{Status: 200, CT: "application/json", Body: []byte(hostileSIEMAck)}
		},
	}}
}

// runSIEMHostile spools hostileSIEMN events, replays them once against the
// hostile endpoint through the real send() and applies the oracles.
func runSIEMHostile(provider Provider, p hostile.Program, known []hostile.Known) *hostile.Harness {
	h := hostile.New(hostile.Config{
		Routes: siemHostileRoutes(), Program: p,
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
		if rec.Redirect != 0 || !rec.Complete || rec.Status < 200 || rec.Status > 299 {
			continue
		}
		delivered++
		if rec.Status == 200 && string(rec.Seen) == hostileSIEMAck {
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
		{Route: 0, Occ: 1, Status: 5},                              // other 2xx
		{Route: 0, Occ: 1, Redir: 1}, {Route: 0, Occ: 1, Redir: 3}, // redirects
		{Route: 0, Occ: 1, Frame: 3}, {Route: 0, Occ: 1, Fault: 2}, {Route: 0, Occ: 1, Enc: 2},
		{Route: 0, Occ: 0, Ops: []hostile.Op{{Code: 8, A: 9, B: 7}}}, // first event only, huge value
	} {
		f.Add(append([]byte{1}, hostile.Encode(p)...))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		prov := hostileSIEMProviders[0]
		if len(in) > 0 {
			prov = hostileSIEMProviders[int(in[0])%len(hostileSIEMProviders)]
			in = in[1:]
		}
		h := runSIEMHostile(prov, hostile.Decode(in), siemKnown)
		defer h.Close()
		h.Finish(t.Fatalf)
	})
}

// siemKnown lists this target's triaged, still-open findings (hostile.Known).
var siemKnown = []hostile.Known{{
	// DEFECT (issue #5598), fix blocked on TODO-CITATION: send() accepts any
	// complete 2xx without reading the body, so a proxy or captive portal that
	// answers 200 drains the backlog. Narrowed to the one oracle tag.
	ID:     "HK-SIEM-ANY-2XX",
	Class:  "DEFECT",
	Prefix: "O5/unacknowledged-2xx-dropped",
	// Directed: a 200 whose body was cut to nothing (shape: empty answer).
	Repro: hostile.Program{Route: 0, Occ: 1, Trunc: 1},
}, {
	// DEFECT (same root: the answer is never read): a 200 status line followed by a
	// connection reset (or a gzip bomb the client never inflates) is a success to
	// send(), so the backlog is dropped although no complete answer arrived. This
	// one needs no provider citation (an unreadable answer acknowledges nothing),
	// but the task scope for HOST-1 keeps production unchanged: see the report.
	ID:     "HK-SIEM-INCOMPLETE-2XX",
	Class:  "DEFECT",
	Prefix: "O5/dropped-without-delivery",
	// Directed: 200 status line, then a reset in the middle of the body.
	Repro: hostile.Program{Route: 0, Occ: 1, Fault: 2},
}}

// TestSIEMHostileKnownFindingsReproduce replays every siemKnown entry with the
// entry NOT applied; it goes red when a finding is fixed.
func TestSIEMHostileKnownFindingsReproduce(t *testing.T) {
	for _, k := range siemKnown {
		t.Run(k.ID, func(t *testing.T) {
			h := runSIEMHostile(ProviderSplunk, k.Repro, nil)
			defer h.Close()
			hostile.RequireKnownReproduces(t, k, h)
		})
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
