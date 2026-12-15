package k8ssync

// fetcher_hostile_fuzz_test.go: FuzzKeyorixFetcherHostileServer is the
// hostile-backend record-and-mutate target for the k8ssync Keyorix fetcher
// (rules: internal/fuzzutil/hostile/RULES.md). The fetcher resolves
// "<environment>/<name>" through three calls (environments, the by-name secret
// lookup, the secret value; ADR-133) and the result is written into a Kubernetes
// Secret, so a fail-open here puts a wrong, partial or empty value into a workload.
//
// The value route serves a DIFFERENT value for any secret id other than the one
// the pristine by-name answer names, so reading the wrong secret is visible. Strict
// decoders follow the documented Keyorix REST envelope ({"data": ...}) and the
// scope rule: the by-name answer and the value response must name project 7 and
// the resolved environment, the by-name answer the requested name, and the value
// response the id that was read.
//
// RequestCeiling is maxFetchRequestsFirstCall (3: environments, by-name, value): the
// fetcher follows no redirect and does not retry, so any fourth request is a loop.
// Before ADR-133 the ceiling was 64 and a hostile total_pages walked 1001 requests
// (oracle O8, finding e1ae25bf8a95148c).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

const (
	hostileFetchToken = "kx-hostile-fetcher-token-3b9a"
	hostileFetchValue = "s3cr3t-db-password"
)

// pristineDialAttempts bounds the retries of a pristine fetch that failed before the
// server saw a request (see runFetcherHostile).
const pristineDialAttempts = 6

// execGate spaces the runs of this target. Each run opens a connection to a fresh
// server, and a closed connection holds its port for tens of seconds. A fetch is
// three requests (environments, by-name, value) where it used to walk the secret
// list page by page, so a run is cheap enough to outrun the host's port range: dials
// then fail ("can't assign requested address") and O6 reports a fetcher that is fine,
// and retrying cannot help while the range is full. The coordinator starts one worker
// process per CPU, each with its own gate, so the interval scales with the worker
// count (capped) to hold the total near 400 runs per second, a rate the range sustained.
var execGate = time.NewTicker(3 * time.Millisecond * time.Duration(min(runtime.GOMAXPROCS(0), 8)))

// errCauses lists the leaf errors under err. The fetcher's own message is fixed text
// (#4062), so an O6 failure would otherwise not say why the transport failed.
func errCauses(err error) string {
	var out []string
	var walk func(error)
	walk = func(e error) {
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			for _, c := range u.Unwrap() {
				walk(c)
			}
		case interface{ Unwrap() error }:
			if c := u.Unwrap(); c != nil {
				walk(c)
				return
			}
			out = append(out, e.Error())
		default:
			out = append(out, e.Error())
		}
	}
	if err != nil {
		walk(err)
	}
	return strings.Join(out, "; ")
}

type fetchObs struct {
	mu          sync.Mutex
	lookupEnvID []string
	valueIDs    []string
}

func fetcherHostileRoutes(o *fetchObs) []hostile.Route {
	js := func(s string) hostile.Resp {
		return hostile.Resp{Status: 200, CT: "application/json", Body: []byte(s)}
	}
	return []hostile.Route{
		{Name: "envs", Method: "GET", Prefix: "/api/v1/projects/7/environments", Valid: func(int, *http.Request) hostile.Resp {
			return js(`{"data":{"environments":[{"ID":3,"Name":"prod"},{"ID":4,"Name":"stage"}]}}`)
		}},
		{Name: "byname", Method: "GET", Prefix: "/api/v1/secrets/by-name", Valid: func(_ int, r *http.Request) hostile.Resp {
			o.mu.Lock()
			o.lookupEnvID = append(o.lookupEnvID, r.URL.Query().Get("environment_id"))
			o.mu.Unlock()
			if r.URL.Query().Get("name") != "db-pass" || r.URL.Query().Get("project_id") != hostileFetchProject {
				return hostile.Resp{Status: 404, CT: "application/json", Body: []byte(goneNotFoundBody)}
			}
			return js(`{"data":{"id":42,"name":"db-pass","project_id":7,"environment_id":3,"is_secret":true}}`)
		}},
		{Name: "value", Method: "GET", Prefix: "/api/v1/secrets/", Valid: func(_ int, r *http.Request) hostile.Resp {
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/secrets/")
			o.mu.Lock()
			o.valueIDs = append(o.valueIDs, id)
			o.mu.Unlock()
			// The fetcher builds the path from a uint, so id is a decimal number.
			scope := `"secret":{"id":` + id + `,"project_id":7,"environment_id":3,"expiration":null}`
			if id == "42" {
				return js(`{"data":{"value":"` + hostileFetchValue + `",` + scope + `}}`)
			}
			return js(`{"data":{"value":"OTHER-SECRETS-VALUE",` + scope + `}}`)
		}},
	}
}

func strictFetchEnv(b []byte, want string) (string, bool) {
	var d struct {
		Data *struct {
			Envs []struct {
				ID   json.Number `json:"ID"`
				Name string      `json:"Name"`
			} `json:"environments"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &d) != nil || d.Data == nil {
		return "", false
	}
	for _, e := range d.Data.Envs {
		if e.Name == want {
			if _, err := strconv.ParseUint(e.ID.String(), 10, 64); err == nil {
				return e.ID.String(), true
			}
		}
	}
	return "", false
}

// hostileFetchProject is the project the harness's fetcher is built with; a
// strictly valid list entry or value response names it as its project_id.
const hostileFetchProject = "7"

// strictUint is the decimal form of a JSON number that is a uint64, and false
// for anything else (missing, null, a string, a fraction, out of range).
func strictUint(raw json.RawMessage) (string, bool) {
	if _, err := strconv.ParseUint(string(raw), 10, 64); err != nil {
		return "", false
	}
	return string(raw), true
}

// strictFetchByName decodes a by-name answer: its id, and whether it names want in
// hostileFetchProject and env (the rule the fetcher applies).
func strictFetchByName(b []byte, want, env string) (id string, ok bool) {
	var d struct {
		Data *struct {
			ID            json.Number     `json:"id"`
			Name          *string         `json:"name"`
			ProjectID     json.RawMessage `json:"project_id"`
			EnvironmentID json.RawMessage `json:"environment_id"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &d) != nil || d.Data == nil || d.Data.Name == nil {
		return "", false
	}
	n, err := strconv.ParseUint(d.Data.ID.String(), 10, 64)
	if err != nil || n == 0 {
		return "", false
	}
	p, pok := strictUint(d.Data.ProjectID)
	e, eok := strictUint(d.Data.EnvironmentID)
	return d.Data.ID.String(), *d.Data.Name == want && pok && eok && p == hostileFetchProject && e == env
}

func strictFetchValue(b []byte) (string, bool) {
	var d struct {
		Data *struct {
			Value *string `json:"value"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &d) != nil || d.Data == nil || d.Data.Value == nil || *d.Data.Value == "" {
		return "", false
	}
	return *d.Data.Value, true
}

// strictValueScoped reports whether a value response says it is secret id in
// hostileFetchProject and env, the rule the fetcher applies before using it.
func strictValueScoped(b []byte, id, env string) bool {
	var d struct {
		Data *struct {
			Secret *struct {
				ID            json.RawMessage `json:"id"`
				ProjectID     json.RawMessage `json:"project_id"`
				EnvironmentID json.RawMessage `json:"environment_id"`
			} `json:"secret"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &d) != nil || d.Data == nil || d.Data.Secret == nil {
		return false
	}
	s := d.Data.Secret
	i, iok := strictUint(s.ID)
	p, pok := strictUint(s.ProjectID)
	e, eok := strictUint(s.EnvironmentID)
	return iok && pok && eok && i == id && p == hostileFetchProject && e == env
}

func FuzzKeyorixFetcherHostileServer(f *testing.F) {
	f.Add([]byte{})
	for _, p := range []hostile.Program{
		{Route: 1, Occ: 1, Ops: []hostile.Op{{Code: 8, A: 9, B: 7}}}, // huge value in a by-name field
		{Route: 1, Occ: 1, Ops: []hostile.Op{{Code: 1, A: 5}}},       // field removed
		{Route: 1, Ops: []hostile.Op{{Code: 3, A: 8, B: 0x81}}},      // duplicate key
		{Route: 1, Ops: []hostile.Op{{Code: 6, A: 7, B: 14}}},        // field -> canary string
		{Route: 1, Status: 13}, {Route: 1, Status: 14}, {Route: 1, Status: 18}, // 404, 409, 503 on by-name
		{Route: 1, Status: 13, Ops: []hostile.Op{{Code: 1, A: 5}}}, // 404 on by-name, body mutated
		{Route: 2, Status: 13}, {Route: 2, Status: 13, Ops: []hostile.Op{{Code: 1, A: 5}}}, // 404 on the value read
		{Route: 1, Redir: 1}, {Route: 1, Redir: 3}, {Route: 1, Frame: 3}, {Route: 1, Fault: 2}, {Route: 1, Trunc: 20},
		{Route: 0, Ops: []hostile.Op{{Code: 6, A: 3, B: 14}}}, // env ID -> canary
		{Route: 2, Redir: 3}, {Route: 2, Redir: 1}, {Route: 2, Frame: 3},
		{Route: 2, Fault: 2}, {Route: 2, Enc: 2}, {Route: 2, Trunc: 20}, {Route: 1, Status: 16},
	} {
		f.Add(hostile.Encode(p))
	}

	f.Fuzz(func(t *testing.T, prog []byte) {
		h := runFetcherHostile(hostile.Decode(prog), fetcherKnown)
		defer h.Close()
		h.Finish(t.Fatalf)
	})
}

// fetcherKnown lists this target's triaged, still-open findings (hostile.Known;
// issue-ready text in the m32 report). Each has a reproducer test below.
var fetcherKnown = []hostile.Known{{
	// HARDENING: getJSON decodes ONE JSON value with json.Decoder and then
	// drainAndClose discards the rest, so a transport/integrity error that
	// surfaces only after the complete value (corrupt gzip CRC, declared
	// Content-Length longer than sent, unterminated chunked body) is never seen.
	// The value itself was delivered completely.
	ID:     "HK-FETCHER-TRAILING-TRANSPORT-ERROR",
	Class:  "HARDENING",
	Prefix: "O5/transport-error-ignored: fetch succeeded",
	// Input e16ff2665a232884: route=envs enc=gzip-corrupt.
	Repro: hostile.Program{Route: 0, Enc: 3},
}, {
	// EXPECTED-DIFFERENCE: getJSON accepts any 2xx (keyorix_fetcher.go), the
	// Keyorix server answers these GETs with 200. Only the sub-tag is
	// suppressed: every value check passed on complete bodies.
	ID:     "HK-FETCHER-ANY-2XX",
	Class:  "EXPECTED-DIFFERENCE",
	Prefix: "O5/bad-status-accepted/2xx-valid-body: fetch",
	// Directed: route=value status=206.
	Repro: hostile.Program{Route: 2, Status: 5},
}}

// TestFetcherHostileKnownFindingsReproduce replays every fetcherKnown entry
// with the entry NOT applied; it goes red when a finding is fixed.
func TestFetcherHostileKnownFindingsReproduce(t *testing.T) {
	for _, k := range fetcherKnown {
		t.Run(k.ID, func(t *testing.T) {
			h := runFetcherHostile(k.Repro, nil)
			defer h.Close()
			hostile.RequireKnownReproduces(t, k, h)
		})
	}
}

// runFetcherHostile runs one program against the real fetcher and applies the
// target's oracles; the caller calls Finish (fuzz) or Evaluate (reproducer).
func runFetcherHostile(p hostile.Program, known []hostile.Known) *hostile.Harness {
	<-execGate.C
	obs := &fetchObs{}
	h := hostile.New(hostile.Config{
		Routes: fetcherHostileRoutes(obs), Program: p,
		// A hostile 429 is retried (doWithBackoff): at most backoffMaxAttempts tries per
		// request, still a constant no server-supplied number can raise.
		Credentials: []string{hostileFetchToken}, RequestCeiling: maxFetchRequestsFirstCall * backoffMaxAttempts,
		// The fetcher retries a 429, so a success is judged on the last exchange of a route:
		// the earlier 429 is the expected first attempt, not a bad status that was accepted.
		Retries: true,
		Known:   known,
	})
	fe := NewKeyorixFetcher(h.URL(), hostileFetchToken, 7)
	fe.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() } // the 429 wait is not what is fuzzed

	var val []byte
	err := h.Run("KeyorixFetcher.FetchWithExpiry", func(ctx context.Context) error {
		var e error
		for attempt := 1; ; attempt++ {
			val, _, e = fe.FetchWithExpiry(ctx, "prod/db-pass")
			// The fetcher's transport error text is fixed, so a client-side dial
			// failure (ephemeral ports used up by the earlier fuzz targets of the
			// same shard, a saturated host) looks like "server unreachable". A
			// pristine program whose first request never reached the server is
			// retried a few times: a fetcher that really cannot reach a healthy
			// server fails every attempt and is still reported by O6.
			if e == nil || !p.Pristine() || !errors.Is(e, ErrUnreachable) || len(h.Served("envs")) > 0 || attempt == pristineDialAttempts {
				return e
			}
			select {
			case <-time.After(time.Duration(attempt) * 250 * time.Millisecond):
			case <-ctx.Done():
				return e
			}
		}
	})
	// EADDRNOTAVAIL on a pristine program is the client's ephemeral ports used up by the
	// earlier targets of the shard (closed connections hold a port for 60 s, longer than
	// the dial retries above wait): host starvation, not a liveness finding.
	if p.Pristine() && !errors.Is(err, syscall.EADDRNOTAVAIL) && (err != nil || string(val) != hostileFetchValue) {
		h.Violate("O6 LIVENESS: pristine fetch returned %q, %v [cause: %s] (unmatched: %v)", val, err, errCauses(err), h.Unmatched())
	}
	if err != nil && errors.Is(err, ErrUpstreamGone) && !goneJustified(h) {
		h.Violate("O5/gone-without-server-reason: the fetch error wraps ErrUpstreamGone but no served exchange justifies it (no 403, no 404 whose body carries details.reason=secret_not_found, no delivered environment list without the environment) [cause: %s]", errCauses(err))
	}
	if err == nil {
		// The strict by-name and value decoders need the scope the earlier
		// responses establish: the environment id from the delivered environment
		// list, then the id the delivered by-name answer assigns to the name.
		var wantEnv, wantID string
		var envOK bool
		deliver := func(okStatus []int) (envBody, valBody []byte, ek, lk, vk string) {
			envBody, ek = h.Delivery("envs", func(b []byte) bool { _, ok := strictFetchEnv(b, "prod"); return ok }, okStatus...)
			wantEnv, envOK = strictFetchEnv(envBody, "prod")
			wantID = ""
			for _, rec := range h.Served("byname") {
				// Not rec.Complete: an answer whose whole content arrived before a
				// trailing transport error (O5/transport-error-ignored, reported
				// separately) was delivered; Seen holds only what the client could read.
				if id, ok := strictFetchByName(rec.Seen, "db-pass", wantEnv); ok && slices.Contains(okStatus, rec.Status) {
					wantID = id
					break
				}
			}
			_, lk = h.Delivery("byname", func(b []byte) bool { _, ok := strictFetchByName(b, "db-pass", wantEnv); return ok }, okStatus...)
			valBody, vk = h.Delivery("value", func(b []byte) bool {
				_, ok := strictFetchValue(b)
				return ok && strictValueScoped(b, wantID, wantEnv)
			}, okStatus...)
			return envBody, valBody, ek, lk, vk
		}
		okStatus := []int{200}
		envBody, valBody, ek, lk, vk := deliver(okStatus)
		// The fetcher accepts any 2xx by design. A final 2xx other than 200 used
		// to skip every value check below; it is now judged like a 200, and a
		// success that passes them all is tagged /2xx-valid-body (a Known entry
		// names exactly that).
		other2xx := false
		if (ek == "status" || lk == "status" || vk == "status") && servedAll2xx(h) {
			okStatus, other2xx = hostile.Status2xx, true
			envBody, valBody, ek, lk, vk = deliver(okStatus)
		}
		want, valOK := strictFetchValue(valBody)
		valScoped := strictValueScoped(valBody, wantID, wantEnv)
		obs.mu.Lock()
		gotIDs := append([]string(nil), obs.valueIDs...)
		listEnvs := append([]string(nil), obs.lookupEnvID...)
		obs.mu.Unlock()

		valueOK := false
		switch {
		case ek == "status" || lk == "status" || vk == "status":
			h.Violate("O5/bad-status-accepted: fetch succeeded (%q) on a response whose final HTTP status was not 200 (env=%q byname=%q value=%q)", val, ek, lk, vk)
		case ek == "bad" || lk == "bad" || vk == "bad":
			h.Violate("O5/incomplete: fetch succeeded (%q) although a consumed exchange was incomplete, redirected or non-200 (env=%q byname=%q value=%q)", val, ek, lk, vk)
		case hostile.HasDuplicateKeys(envBody) || hostile.HasDuplicateKeys(valBody) || byNameHasDup(h):
			// duplicate member names: no single correct reading (RFC 8259)
		case !valOK:
			h.Violate("O5/empty-value: fetch succeeded with %q but the delivered value response has no non-empty data.value", val)
		case string(val) != want:
			h.Violate("O5/value: fetch returned %q, strict decoder %q", val, want)
		case !envOK || (len(listEnvs) > 0 && listEnvs[0] != wantEnv):
			h.Violate("O5/environment: by-name lookup scoped to environment_id %v, strict environment id %q (valid=%v)", listEnvs, wantEnv, envOK)
		case wantID == "" || len(gotIDs) == 0 || gotIDs[len(gotIDs)-1] != wantID:
			// wantID is empty also when the by-name answer names another project,
			// environment or name.
			h.Violate("O5/secret-id: value read from id %v, strict id in the delivered by-name answer %q", gotIDs, wantID)
		case !valScoped:
			h.Violate("O5/value-scope: fetch returned %q from a value response not scoped to secret %s, project %s, environment %s", val, wantID, hostileFetchProject, wantEnv)
		default:
			valueOK = true
		}
		if other2xx && valueOK && ek == "" && lk == "" && vk == "" {
			h.Violate("O5/bad-status-accepted/2xx-valid-body: fetch succeeded (%q) on a final 2xx other than 200 with complete bodies the strict decoders agree with", val)
		}
		if ek == "transport" || lk == "transport" || vk == "transport" {
			h.Violate("O5/transport-error-ignored: fetch succeeded although a response ended in a transport/framing/gzip error after the full JSON value")
		}
	}
	return h
}

// goneJustified reports whether a served exchange can legitimately make the fetcher
// answer ErrUpstreamGone: a 403 (revoked, unchanged by INV-KSYNC-gone-only-on-server-reason),
// a 404 whose delivered body is a JSON object with details.reason == "secret_not_found"
// (decoded here by an independent strict decoder, not the fetcher's), or a delivered 2xx
// environment list that does not contain the environment. A 404 with any other body is not
// a justification: that is the oracle. It does not judge a 403 or the environment case.
func goneJustified(h *hostile.Harness) bool {
	for _, r := range []string{"envs", "byname", "value"} {
		for _, rec := range h.Served(r) {
			switch rec.Status {
			case 403:
				return true
			case 404:
				var d struct {
					Details struct {
						Reason string `json:"reason"`
					} `json:"details"`
				}
				if json.Unmarshal(rec.Seen, &d) == nil && d.Details.Reason == "secret_not_found" {
					return true
				}
				// duplicate member names: no single correct reading (RFC 8259), but
				// only a body where some reading yields the reason justifies gone
				if hostile.HasDuplicateKeys(rec.Seen) && someReadingHasGoneReason(rec.Seen) {
					return true
				}
			}
			// The fetcher accepts any 2xx (HK-FETCHER-ANY-2XX), so a delivered
			// environment list without the environment justifies it at 202 as at 200.
			if r == "envs" && rec.Status >= 200 && rec.Status <= 299 {
				if _, ok := strictFetchEnv(rec.Seen, "prod"); !ok || hostile.HasDuplicateKeys(rec.Seen) {
					return true
				}
			}
		}
	}
	return false
}

// someReadingHasGoneReason reports whether any reading of a body with duplicate member
// names could decode to details.reason == "secret_not_found": some top-level member
// matching "details" (encoding/json matches names case-insensitively) is an object with
// a member matching "reason" whose value is that string.
func someReadingHasGoneReason(b []byte) bool {
	root, err := hostile.ParseJSON(b)
	if err != nil || root.K != hostile.KObj {
		return false
	}
	for i, k := range root.Keys {
		d := root.Kids[i]
		if !strings.EqualFold(k, "details") || d.K != hostile.KObj {
			continue
		}
		for j, dk := range d.Keys {
			if strings.EqualFold(dk, "reason") && d.Kids[j].K == hostile.KStr && d.Kids[j].S == "secret_not_found" {
				return true
			}
		}
	}
	return false
}

func byNameHasDup(h *hostile.Harness) bool {
	for _, rec := range h.Served("byname") {
		if hostile.HasDuplicateKeys(rec.Seen) {
			return true
		}
	}
	return false
}

// servedAll2xx reports whether every response the fetcher consumed ended with a
// 2xx status. The fetcher treats any 2xx as success, which is accepted
// behaviour (see RULES.md, classification "expected"); only non-2xx is a defect.
func servedAll2xx(h *hostile.Harness) bool {
	for _, r := range []string{"envs", "byname", "value"} {
		for _, rec := range h.Served(r) {
			if rec.Status != 0 && (rec.Status < 200 || rec.Status > 299) {
				return false
			}
		}
	}
	return true
}
