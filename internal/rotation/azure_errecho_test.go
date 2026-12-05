package rotation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// KFZ-2026-191 (ERR-ECHO-3): the Graph response body is server-controlled and must not
// reach the error returned for a non-2xx answer or an unparsable 2xx body (rule #4062).
func TestAzureGraphClient_Do_NeverEchoesServerBytes(t *testing.T) {
	const canary = "CANARYPROBE"
	const numCanary = "314159265358979"
	cases := []struct {
		name   string
		status int
		body   string
		out    any
	}{
		{"non-2xx body", http.StatusBadRequest, `{"error":{"message":"` + canary + `"}}`, nil},
		{"non-2xx plain body", http.StatusInternalServerError, canary, nil},
		{"2xx wrong-typed numeric literal", http.StatusOK, `{"keyId":` + numCanary + `.5}`, &struct {
			KeyID string `json:"keyId"`
		}{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			c := &azureGraphClient{tokenSource: &fakeTokenCredential{token: "tok"}, http: srv.Client()}
			err := c.do(context.Background(), http.MethodGet, srv.URL+"/x", nil, tc.out)
			if err == nil {
				t.Fatal("expected an error")
			}
			if s := err.Error(); strings.Contains(s, canary) || strings.Contains(s, numCanary) {
				t.Fatalf("server bytes reached the error (#4062): %v", err)
			}
		})
	}
}
