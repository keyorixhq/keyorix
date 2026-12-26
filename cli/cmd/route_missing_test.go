package cmd

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

// TestRouteMissing_ErrorNamesSideAndKeepsExitCode: a missing route says the server does not
// know this command and which side to update, with the documented exit code of its status;
// a real "secret not found" keeps its own wording.
func TestRouteMissing_ErrorNamesSideAndKeepsExitCode(t *testing.T) {
	routerBody := []byte(`{"code":404,"error":"NotFound","message":"not found","success":false}`)
	secretBody := []byte(`{"success":false,"error":"NotFound","message":"Secret not found","code":404,"details":{"reason":"secret_not_found"}}`)
	cases := []struct {
		name     string
		epoch    string
		status   int
		body     []byte
		wantCode int
		want     string
		notWant  string
	}{
		{"older server", "1", 404, routerBody, exitNotFound, "does not know this command", ""},
		{"newer server", "2", 404, routerBody, exitNotFound, "update the CLI", ""},
		{"same epoch", "1", 404, routerBody, exitNotFound, "update the server", ""},
		{"method missing", "1", 405, nil, exitFailure, "does not know this command", ""},
		{"secret not found", "1", 404, secretBody, exitNotFound, "Secret not found", "does not know"},
		{"ADR-096 403", "1", 403, []byte(`{"success":false,"error":"Forbidden","message":"access denied","code":403}`), exitPermission, "access denied", "does not know"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer apiclient.SetVersionNoticeOutput(io.Discard)()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(apiclient.APIVersionHeader, tc.epoch)
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()
			client, err := newAPIClient(srv.URL, "tok")
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.ListProjectsWithResponse(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range []error{
				httpStatusError("failed to list projects", resp.StatusCode(), resp.Body),
				apiError("list projects", resp.StatusCode(), resp.Body),
			} {
				code, msg := classifyError(e, true)
				var ee *exitError
				if code != tc.wantCode || !errors.As(e, &ee) {
					t.Fatalf("exit code %d, want %d (%v)", code, tc.wantCode, e)
				}
				if !strings.Contains(msg, tc.want) || (tc.notWant != "" && strings.Contains(msg, tc.notWant)) {
					t.Fatalf("message %q: want %q, not %q", msg, tc.want, tc.notWant)
				}
			}
		})
	}
}
