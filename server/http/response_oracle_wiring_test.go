package http

// Wiring of internal/fuzzutil/resporacle (docs/fuzzing/response-oracles.md) into the
// canary route sweep (and so FuzzCanaryRouteSweep and TestCanaryRouteSweep) and into
// the oracle-retrofit policy replay. Default OFF: set KX_RESPONSE_ORACLE=1 to record
// findings (class -> route -> count, no response bytes), KX_RESPONSE_ORACLE=fail to
// also fail the fuzz target on a high-severity finding.
//
// Does NOT verify anything about the request side, and a recorder has no TLS, so
// HSTS and cookie Secure are judged only when the request says it was HTTPS.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/resporacle"
)

func respOracleMode() string { return os.Getenv(resporacle.EnvEnable) }

func (s *sweep) responseOracle(r *sweepReq, rec *httptest.ResponseRecorder) {
	mode := respOracleMode()
	if mode == "" || mode == "0" {
		return
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if r.Header != nil {
		req.Header = r.Header.Clone()
	}
	req.Method = r.Method
	if i := strings.Index(r.Target, "?"); i >= 0 {
		req.URL.Path = r.Target[:i]
	} else {
		req.URL.Path = r.Target
	}
	for _, f := range resporacle.Check(req, rec.Result()) {
		if s.respHits == nil {
			s.respHits = map[string]map[string]int{}
		}
		if s.respHits[f.Class] == nil {
			s.respHits[f.Class] = map[string]int{}
		}
		s.respHits[f.Class][r.Route+" "+f.Where]++
		if out := os.Getenv("KX_RESPONSE_ORACLE_OUT"); out != "" { // class, severity, route, principal, status, where, digest: no bytes
			if fh, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				_, _ = fh.WriteString(strings.Join([]string{f.Class, f.Severity, r.Route, r.Principal, strconv.Itoa(rec.Code), f.Where, f.Digest}, "\t") + "\n")
				_ = fh.Close()
			}
		}
		if mode == "fail" && f.Severity == "high" {
			s.oracleFails = append(s.oracleFails, "response oracle "+f.Class+" "+r.Route+" digest="+f.Digest)
		}
	}
}

// respHitLines renders the hits, sorted, as "class route where n".
func (s *sweep) respHitLines() []string {
	var out []string
	for c, m := range s.respHits {
		for k, n := range m {
			out = append(out, c+"\t"+k+"\t"+strconv.Itoa(n))
		}
	}
	sort.Strings(out)
	return out
}

// TestResponseOracleWiringIsOffByDefault and ...Records prove the flag gates the hook:
// the same planted request records nothing when off and a finding when on.
func TestResponseOracleWiring(t *testing.T) {
	plant := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("goroutine 7 [running]:\nmain.f()"))
	}
	run := func(mode string) *sweep {
		t.Setenv(resporacle.EnvEnable, mode)
		s := &sweep{}
		rec := httptest.NewRecorder()
		plant(rec, nil)
		s.responseOracle(&sweepReq{Method: "GET", Target: "/x", Route: "GET /x"}, rec)
		return s
	}
	if s := run(""); len(s.respHits) != 0 {
		t.Fatalf("flag off must record nothing, got %v", s.respHits)
	}
	if s := run("1"); len(s.respHits[resporacle.ClassStackTrace]) == 0 {
		t.Fatalf("flag on must record the planted trace, got %v", s.respHits)
	}
	if s := run("fail"); len(s.oracleFails) == 0 {
		t.Fatal("fail mode must turn a high finding into an oracle failure")
	}
}
