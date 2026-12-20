package http

// nul_input_pg_test.go — the NUL-in-a-string-parameter answers over PostgreSQL, the
// backend that rejects the byte (SQLSTATE 22021). Each request below answered 500 before
// the byte was refused at the edge. Skips without KEYORIX_TEST_PG_DSN.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

func TestNULInput_PostgresRoutesAnswer400(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	t.Cleanup(i18n.ResetForTesting)
	db := fuzzworld.OpenPostgres(t, "nulin")
	if db == nil {
		t.Skip("KEYORIX_TEST_PG_DSN not set")
	}
	fuzzworld.Bootstrap(t, db)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetBootstrapToken("nul-bootstrap-token")
	ctx := context.Background()
	if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{Username: "nuladmin", Email: "nuladmin@example.com", Password: "TestPassword123!", Token: "nul-bootstrap-token"}); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	session, _, err := c.Login(ctx, &core.LoginRequest{Username: "nuladmin", Password: "TestPassword123!"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	proj, err := c.CreateProject(ctx, "nul-proj", "")
	if err != nil {
		t.Fatalf("project: %v", err)
	}
	router, err := NewRouter(&config.Config{}, c)
	if err != nil {
		t.Fatalf("router: %v", err)
	}

	q := func(path string) string {
		var kv []string
		for _, k := range nulKeys {
			kv = append(kv, k+"=a%00b")
		}
		return path + "?" + strings.Join(kv, "&")
	}
	const js = "application/json"
	anomaly := `{"off_hours_enabled":true,"off_hours_timezone":"a\u0000b"}`
	campaigns := fmt.Sprintf("/api/v1/projects/%d/access-review/campaigns", proj.ID)
	campaign := `{"name":"a\u0000b","title":"a\u0000b","description":"a\u0000b"}`
	// The handlers decode JSON whatever the Content-Type says, so each body goes with
	// application/json, with no Content-Type, and with the types curl and forms send.
	cases := []struct{ method, target, ctype, body string }{
		{"GET", q("/api/v1/users"), "", ""},
		{"GET", q("/api/v1/users/search"), "", ""},
		{"GET", q("/api/v1/secrets"), "", ""},
		{"GET", q("/api/v1/roles/by-name"), "", ""},
		{"PUT", "/api/v1/admin/anomaly-config", js, anomaly},
		{"POST", campaigns, js, campaign},
		{"PUT", "/api/v1/admin/anomaly-config", "", anomaly},
		{"POST", campaigns, "", campaign},
		{"PUT", "/api/v1/admin/anomaly-config", "text/plain", anomaly},
		{"POST", campaigns, "application/x-www-form-urlencoded", campaign},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+session.SessionToken)
		if tc.ctype != "" {
			req.Header.Set("Content-Type", tc.ctype)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s (Content-Type %q): got %d, want 400; body: %s", tc.method, strings.SplitN(tc.target, "?", 2)[0], tc.ctype, rec.Code, rec.Body.String())
		}
	}
}
