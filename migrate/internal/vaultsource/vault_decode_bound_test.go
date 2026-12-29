// Unit tests for the decode bound of a secret READ: what read may allocate is bounded by the
// shape of the answer, not only by its byte length, and large legitimate secrets still import.
// See INV-VAULTSOURCE-read-decode-bounded.
package vaultsource

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// kvV2Read wraps a KV v2 data object in a READ answer.
func kvV2Read(data string) []byte {
	return []byte(`{"data":{"data":` + data + `,"metadata":{"version":3,"created_time":"2026-01-01T00:00:00Z","destroyed":false}}}`)
}

// walkOneLeaf serves a one-leaf KV v2 tree (secret/db) whose READ answer is readBody and returns
// what Walk found plus the bytes allocated during New and Walk. The body is built before the
// measurement starts, so the server's own work is a plain write. Not parallel: TotalAlloc is
// process-wide.
func walkOneLeaf(t *testing.T, readBody []byte) ([]Entry, []Skipped, uint64, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts"):
			_, _ = w.Write([]byte(`{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/metadata"):
			_, _ = w.Write([]byte(`{"data":{"keys":["db"]}}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data/db"):
			_, _ = w.Write(readBody)
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusTeapot)
		}
	}))
	defer srv.Close()

	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	c, err := New(context.Background(), Config{Addr: srv.URL, Mount: "secret", Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	entries, skipped, err := c.Walk(context.Background(), "", false)
	runtime.ReadMemStats(&m1)
	return entries, skipped, m1.TotalAlloc - m0.TotalAlloc, err
}

// boundedSkip asserts the hostile answer was refused: nothing imported, the leaf reported as
// Skipped with a reason containing want, and at most maxAlloc bytes allocated.
func boundedSkip(t *testing.T, body []byte, want string, maxAlloc uint64) {
	t.Helper()
	entries, skipped, alloc, err := walkOneLeaf(t, body)
	if err != nil {
		t.Fatalf("Walk: %v (want the leaf reported as Skipped, not an aborted walk)", err)
	}
	if len(entries) != 0 {
		t.Fatalf("Walk imported %d entries from a %d byte hostile answer, want none", len(entries), len(body))
	}
	if len(skipped) != 1 || skipped[0].Path != "db" || !strings.Contains(skipped[0].Reason, want) {
		t.Fatalf("Skipped = %+v, want one entry for db whose reason names %q", skipped, want)
	}
	if strings.Contains(skipped[0].Reason, "kx-canary") {
		t.Fatalf("Skipped reason repeats the secret value: %q", skipped[0].Reason)
	}
	if alloc > maxAlloc {
		t.Fatalf("Walk allocated %d bytes for a %d byte answer (x%d), want <= %d", alloc, len(body), alloc/uint64(len(body)), maxAlloc)
	}
	t.Logf("%d byte answer: allocated %d bytes, reason %q", len(body), alloc, skipped[0].Reason)
}

// TestWalk_NestedSecretValueDecodeBounded is the regression for the fuzz input
// testdata/fuzz/FuzzVaultSourceHostileWalk/o4-nested-value-amplification: a 7.5MB answer whose
// field value is a list of 60,000 values each nested 16 objects deep. Decoded into
// map[string]any it allocated about 520MB, 462MB of it live at once (one small map per 5 bytes
// of input), while a plain string value of the same size costs about 46MB. It must now be
// refused before decoding, as a reported Skipped.
func TestWalk_NestedSecretValueDecodeBounded(t *testing.T) {
	elem := strings.Repeat(`{"a":`, 16) + `"kx-canary"` + strings.Repeat("}", 16)
	value := "[" + strings.TrimSuffix(strings.Repeat(elem+",", 60000), ",") + "]"
	boundedSkip(t, kvV2Read(`{"password":`+value+`}`), "JSON tokens", 64<<20)
}

// TestWalk_ManyFieldsSecretDecodeBounded: the same amplification through breadth, a 7.5MB answer
// of about 540,000 tiny fields (each a map entry and an Entry), which allocated about 400MB.
func TestWalk_ManyFieldsSecretDecodeBounded(t *testing.T) {
	boundedSkip(t, kvV2Read(manyFields("")), "JSON tokens", 64<<20)
}

// manyFields returns a 7.5MB KV data object of about 540,000 tiny fields whose first members are
// prefix (empty, or members ending in a comma).
func manyFields(prefix string) string {
	var b strings.Builder
	b.WriteString("{" + prefix)
	for i := 0; b.Len() < 7_500_000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"k` + strconv.Itoa(i) + `":"v"`)
	}
	b.WriteString("}")
	return b.String()
}

// TestWalk_SyntaxDivergenceDoesNotLiftTokenBound: encoding/json accepts duplicate object names
// and invalid UTF-8, so the token count must read them too. When it stopped at either one and
// let the answer through, a one-member prefix in front of the breadth or nested payload imported
// all of it (about 377MB for the breadth form). Both must be Skipped like the plain payloads.
func TestWalk_SyntaxDivergenceDoesNotLiftTokenBound(t *testing.T) {
	elem := strings.Repeat(`{"a":`, 16) + `"kx-canary"` + strings.Repeat("}", 16)
	nested := "[" + strings.TrimSuffix(strings.Repeat(elem+",", 60000), ",") + "]"
	for _, tc := range []struct{ name, data string }{
		{"duplicate-name-many-fields", manyFields(`"a":"x","a":"y",`)},
		{"invalid-utf8-many-fields", manyFields("\"a\":\"\xff\",")},
		{"duplicate-name-nested", `{"a":"x","a":"y","password":` + nested + `}`},
		{"invalid-utf8-nested", "{\"a\":\"\xff\",\"password\":" + nested + "}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			boundedSkip(t, kvV2Read(tc.data), "JSON tokens", 64<<20)
		})
	}
}

// TestWalk_InvalidJSONReadIsAnError: an answer the token count cannot read to its end is not
// decoded. The walk fails with an error that carries no server bytes, and nothing is imported.
func TestWalk_InvalidJSONReadIsAnError(t *testing.T) {
	for _, body := range []string{
		`{"data":{"data":{"password":"kx-canary"`, // truncated
		`{"data":{"data":{"password":"kx-canary"}}}kx-canary`,
		``,
	} {
		entries, _, _, err := walkOneLeaf(t, []byte(body))
		if err == nil || len(entries) != 0 {
			t.Fatalf("Walk(%.30q) = %d entries, err %v; want an error and nothing imported", body, len(entries), err)
		}
		if strings.Contains(err.Error(), "kx-canary") {
			t.Fatalf("Walk(%.30q) error repeats server bytes: %v", body, err)
		}
	}
}

// TestWalk_OversizedReadIsSkippedNamingLimit: an answer past the 10 MiB read cap used to be cut
// off silently and fail the whole walk as "unexpected end of JSON input". It is now reported as
// a Skipped leaf whose reason names the limit.
func TestWalk_OversizedReadIsSkippedNamingLimit(t *testing.T) {
	boundedSkip(t, kvV2Read(`{"password":"`+strings.Repeat("A", 11<<20)+`"}`), "10 MiB read limit", 64<<20)
}

// TestWalk_LargeLegitimateSecretImports: the bound must not refuse real secrets. Vault's default
// integrated storage caps one entry at 1 MiB (raft max_entry_size 1048576), the largest secret a
// default Vault stores; Vault's JSON encoder escapes <, > and & as \u003c etc., so the same 1 MiB
// of such characters arrives as a 6 MiB answer. A 9.5 MiB value (a raised max_entry_size, still
// under this client's 10 MiB read cap) must import too. Each imports exactly, at a cost linear in
// its size (about 6x today: read buffer, raw copy, decoded string, Entry string).
func TestWalk_LargeLegitimateSecretImports(t *testing.T) {
	for _, tc := range []struct {
		name, wire, want string
	}{
		{"vault-default-max-entry-1MiB", strings.Repeat("A", 1<<20), strings.Repeat("A", 1<<20)},
		{"1MiB-html-escaped-to-6MiB", strings.Repeat(`\u003c`, 1<<20), strings.Repeat("<", 1<<20)},
		{"9.5MiB-under-read-cap", strings.Repeat("A", 9500<<10), strings.Repeat("A", 9500<<10)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := kvV2Read(`{"password":"` + tc.wire + `"}`)
			entries, skipped, alloc, err := walkOneLeaf(t, body)
			if err != nil || len(skipped) != 0 || len(entries) != 1 {
				t.Fatalf("Walk = %d entries, skipped %+v, err %v; want the one secret imported", len(entries), skipped, err)
			}
			if e := entries[0]; e.Path != "db" || e.Field != "password" || e.Value != tc.want {
				t.Fatalf("imported %s#%s with a %d byte value, want db#password with the %d byte value", e.Path, e.Field, len(e.Value), len(tc.want))
			}
			if limit := 10*uint64(len(body)) + 8<<20; alloc > limit {
				t.Fatalf("Walk allocated %d bytes for a %d byte legitimate answer, want <= %d", alloc, len(body), limit)
			}
			t.Logf("%d byte answer: allocated %d bytes (x%.1f)", len(body), alloc, float64(alloc)/float64(len(body)))
		})
	}
}

// TestWalk_StructuredValueUnderTokenLimitImports: a structured field value with about 90,000
// tokens (under the limit) still imports, and its decode stays cheap in absolute terms.
func TestWalk_StructuredValueUnderTokenLimitImports(t *testing.T) {
	elem := strings.Repeat(`{"a":`, 5) + `"v"` + strings.Repeat("}", 5)
	value := "[" + strings.TrimSuffix(strings.Repeat(elem+",", 5500), ",") + "]"
	entries, skipped, alloc, err := walkOneLeaf(t, kvV2Read(`{"config":`+value+`}`))
	if err != nil || len(skipped) != 0 || len(entries) != 1 || entries[0].Field != "config" {
		t.Fatalf("Walk = %d entries, skipped %+v, err %v; want the structured field imported", len(entries), skipped, err)
	}
	if alloc > 64<<20 {
		t.Fatalf("Walk allocated %d bytes for a structured value under the token limit, want <= 64MiB", alloc)
	}
	t.Logf("allocated %d bytes", alloc)
}
