package vaultsource

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// structuredFields is one secret holding every JSON type a KV field can take. Walk must carry a
// string as itself and every other type as its compact JSON text, never as Go's "%v" rendering
// ("map[a:b]"): the same rule splitjson applies for the cloud sources.
const structuredFields = `{"cfg":{"a":"b"},"n":5,"ok":true,"s":"x","list":[1,"two"]}`

// fakeKV serves one leaf "app" under mount "secret" with the given KV version and fields JSON, and
// records the X-Vault-Namespace header of every request.
func fakeKV(t *testing.T, version int, fields string, namespaces *[]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if namespaces != nil {
			*namespaces = append(*namespaces, r.Header.Get("X-Vault-Namespace"))
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts"):
			if version == 2 {
				_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"2"}}}`))
			} else {
				_, _ = w.Write([]byte(`{"data":{"path":"secret/","options":{"version":"1"}}}`))
			}
		case r.URL.Path == "/v1/secret/metadata/" || r.URL.Path == "/v1/secret/metadata" || (r.URL.Path == "/v1/secret" && r.URL.Query().Get("list") == "true"):
			_, _ = w.Write([]byte(`{"data":{"keys":["app"]}}`))
		case r.URL.Path == "/v1/secret/metadata/app" || (r.URL.Path == "/v1/secret/app" && version == 1 && r.URL.Query().Get("list") == "true"):
			http.Error(w, `{"errors":[]}`, http.StatusNotFound)
		case r.URL.Path == "/v1/secret/data/app":
			_, _ = w.Write([]byte(`{"data":{"data":` + fields + `,"metadata":{"version":1}}}`))
		case r.URL.Path == "/v1/secret/app":
			_, _ = w.Write([]byte(`{"data":` + fields + `}`))
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusTeapot)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWalk_NonStringFieldsKeepCompactJSON(t *testing.T) {
	cases := []struct {
		name      string
		version   int
		namespace string
		fields    string
		want      map[string]string // field -> value
	}{
		{"kv2", 2, "", structuredFields, map[string]string{"cfg": `{"a":"b"}`, "n": "5", "ok": "true", "s": "x", "list": `[1,"two"]`}},
		{"kv1", 1, "", structuredFields, map[string]string{"cfg": `{"a":"b"}`, "n": "5", "ok": "true", "s": "x", "list": `[1,"two"]`}},
		{"kv2 openbao namespace", 2, "team-a", structuredFields, map[string]string{"cfg": `{"a":"b"}`, "n": "5", "ok": "true", "s": "x", "list": `[1,"two"]`}},
		{"kv1 namespace", 1, "team-a", structuredFields, map[string]string{"cfg": `{"a":"b"}`, "n": "5", "ok": "true", "s": "x", "list": `[1,"two"]`}},
		{"kv2 single value field holds an object", 2, "", `{"value":{"a":"b"}}`, map[string]string{"": `{"a":"b"}`}},
		{"kv1 single value field holds a number", 1, "", `{"value":12345678901234567890}`, map[string]string{"": "12345678901234567890"}},
		{"kv2 plain strings are unchanged", 2, "", `{"user":"alice","pw":"p\"q"}`, map[string]string{"user": "alice", "pw": `p"q`}},
		{"kv2 single string value field", 2, "", `{"value":"s3cret"}`, map[string]string{"": "s3cret"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var namespaces []string
			srv := fakeKV(t, tc.version, tc.fields, &namespaces)
			c, err := New(context.Background(), Config{Addr: srv.URL, Mount: "secret", Token: "t", Namespace: tc.namespace})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			entries, skipped, err := c.Walk(context.Background(), "", false)
			if err != nil {
				t.Fatalf("Walk: %v", err)
			}
			if len(skipped) != 0 {
				t.Fatalf("skipped = %+v, want none", skipped)
			}
			got := map[string]string{}
			for _, e := range entries {
				got[e.Field] = e.Value
			}
			if len(got) != len(tc.want) {
				t.Fatalf("entries = %v, want %v", got, tc.want)
			}
			for f, v := range tc.want {
				if got[f] != v {
					t.Errorf("field %q = %q, want %q", f, got[f], v)
				}
			}
			if tc.namespace != "" {
				for _, ns := range namespaces {
					if ns != tc.namespace {
						t.Fatalf("a request carried namespace %q, want %q on every request", ns, tc.namespace)
					}
				}
			}
		})
	}
}
