package dynamic

// ORACLE-TIME-1: the creation step of a time-bound credential, checked by the
// virtual-time oracle's issued-expiry rule (internal/fuzzutil/timeoracle,
// docs/fuzzing/time-oracle.md): whatever the backing API answers, a
// credential the engine hands out carries an expiry that lies after the
// moment of issue and within the lifetime that was requested; an answer that
// cannot give one is an error, never a credential that outlives every later
// instant.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/timeoracle"
)

// oracleK8sEngine is an engine whose real REST minter talks to a stub API
// server; handler decides every response.
func oracleK8sEngine(t *testing.T, handler http.HandlerFunc) *KubernetesEngine {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &KubernetesEngine{minter: &realK8sMinter{
		host:  srv.URL,
		token: "t",
		hc:    &http.Client{Timeout: 5 * time.Second, CheckRedirect: refuseRedirect},
	}}
}

func TestTimeOracle_KubernetesIssuedExpiry(t *testing.T) {
	const ttl = time.Hour
	stamp := func(at time.Time) string { return strconv.Quote(at.UTC().Format(time.RFC3339)) }
	issued := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name  string
		reply string
	}{
		{"expiry key absent", `{"status":{"token":"tok"}}`},
		{"expiry null", `{"status":{"token":"tok","expirationTimestamp":null}}`},
		{"expiry empty", `{"status":{"token":"tok","expirationTimestamp":""}}`},
		{"expiry not a time", `{"status":{"token":"tok","expirationTimestamp":"tomorrow"}}`},
		{"expiry a number", `{"status":{"token":"tok","expirationTimestamp":12345}}`},
		{"expiry already past", `{"status":{"token":"tok","expirationTimestamp":` + stamp(issued.Add(-time.Hour)) + `}}`},
		{"expiry at the requested lifetime", `{"status":{"token":"tok","expirationTimestamp":` + stamp(issued.Add(ttl)) + `}}`},
		{"expiry inside the requested lifetime", `{"status":{"token":"tok","expirationTimestamp":` + stamp(issued.Add(ttl/2)) + `}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := oracleK8sEngine(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.reply)) })
			cred, _, err := e.Issue(context.Background(), `{"namespace":"ns","service_account":"sa"}`, "", ttl)
			if err != nil {
				return // refusing to issue is the fail-closed answer for every case
			}
			expiry, perr := time.Parse(time.RFC3339, cred.Fields["expiration"])
			timeoracle.Require(t, timeoracle.IssuedExpiry("k8s-token-expiry", issued, expiry, cred.Fields["expiration"] != "" && perr == nil, ttl))
		})
	}
}
