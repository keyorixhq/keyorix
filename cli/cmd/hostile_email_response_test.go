package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// #4797: before runtime v1.10.0, oapi-codegen's openapi_types.Email stored the unquoted
// address on decode and then refused to marshal it back; since v1.10.0 it rejects such a
// value on decode, which would still fail a whole response. These tests pin that the
// commands which print a response email never go through that type: they decode the field as
// a plain string and show the address exactly as sent. The remaining openapi_types.Email
// fields in the generated client are request bodies only, built from operator input by
// cliEmailAddress (emailflag.go).

const hostileQuotedEmail = `"a b"@x.io`

func TestRunSoDViolations_KeepsQuotedLocalPartEmailVerbatim(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/sod/violations" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"violations":[{"policy_name":"p","username":"alice","email":"\"a b\"@x.io","permission_a":"roles.assign","permission_b":"secrets.delete"}],"count":1,"degraded":false,"degraded_reasons":null}}`)
	}))
	defer srv.Close()
	setSoDCreds(t, srv)

	out := captureStdout(t, func() {
		if err := sodViolationsCmd.RunE(sodViolationsCmd, nil); err != nil {
			t.Fatalf("sod violations: %v", err)
		}
	})
	if !containsAll(out, "alice <"+hostileQuotedEmail+">") {
		t.Fatalf("quoted-local-part email changed or dropped: %q", out)
	}
}

func TestRunAccessReview_KeepsQuotedLocalPartEmailVerbatim(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/projects/3/access-review" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"entries":[{"principal_type":"user","principal_id":1,"principal_name":"al","email":"\"a b\"@x.io","source":"role","role_id":2,"role_name":"r","access_level":"write","environment_id":0,"last_used_at":null}],"count":1}}`)
	}))
	defer srv.Close()
	setAccessReviewCreds(t, srv)
	accessReviewProject = 3
	defer func() { accessReviewProject = 0 }()

	out := captureStdout(t, func() {
		if err := runAccessReview(accessReviewCmd, nil); err != nil {
			t.Fatalf("runAccessReview: %v", err)
		}
	})
	if !containsAll(out, "al <"+hostileQuotedEmail+">") {
		t.Fatalf("quoted-local-part email changed or dropped: %q", out)
	}
}
