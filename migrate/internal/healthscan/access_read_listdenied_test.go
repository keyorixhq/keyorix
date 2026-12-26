package healthscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// authListServer serves sys/auth with one mount of mountType and answers the mount's LIST path
// (listPath, e.g. /v1/auth/approle/role) with status. A 200 returns one entry whose own read is
// served too, so the control case is a complete, non-empty read.
func authListServer(t *testing.T, mountType, listPath string, status int) *Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sys/auth", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"` + mountType + `/":{"type":"` + mountType + `"}}}`))
	})
	mux.HandleFunc(listPath, func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"keys":["one"]}}`))
	})
	mux.HandleFunc(listPath+"/one", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"token_policies":["p"]}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &Client{addr: srv.URL, token: "t", hc: srv.Client()}
}

// A role/user LIST that Vault refuses (403) or fails (5xx) must be an error naming the path and
// the capability the token lacks. Treating it as "no roles" made plan-access print an empty plan
// and exit 0 (#6104). A 404 is Vault's answer for "no entries", the one legitimately empty case.
func TestListAuthEntries_DeniedOrFailedListIsAnError(t *testing.T) {
	kinds := []struct {
		name, mountType, listPath, wantPath string
		list                                func(context.Context, *Client) error
	}{
		{"approle", "approle", "/v1/auth/approle/role", "auth/approle/role/", func(ctx context.Context, c *Client) error {
			_, _, _, _, err := ListAppRoleRoleConfigs(ctx, c)
			return err
		}},
		{"kubernetes", "kubernetes", "/v1/auth/kubernetes/role", "auth/kubernetes/role/", func(ctx context.Context, c *Client) error {
			_, _, _, _, err := ListKubernetesAuthRoleConfigs(ctx, c)
			return err
		}},
		{"userpass", "userpass", "/v1/auth/userpass/users", "auth/userpass/users/", func(ctx context.Context, c *Client) error {
			_, _, _, _, err := ListUserpassUsers(ctx, c)
			return err
		}},
	}
	for _, k := range kinds {
		t.Run(k.name+"/403", func(t *testing.T) {
			err := k.list(t.Context(), authListServer(t, k.mountType, k.listPath, http.StatusForbidden))
			if err == nil {
				t.Fatal("denied LIST returned nil, want an error")
			}
			for _, want := range []string{k.wantPath, `"list"`, "403"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q lacks %q", err, want)
				}
			}
		})
		t.Run(k.name+"/500", func(t *testing.T) {
			err := k.list(t.Context(), authListServer(t, k.mountType, k.listPath, http.StatusInternalServerError))
			if err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), strings.TrimSuffix(k.wantPath, "/")) {
				t.Fatalf("failed LIST error = %v, want one naming %s and HTTP 500", err, k.wantPath)
			}
		})
		t.Run(k.name+"/404-is-empty", func(t *testing.T) {
			if err := k.list(t.Context(), authListServer(t, k.mountType, k.listPath, http.StatusNotFound)); err != nil {
				t.Fatalf("404 (no entries) returned %v, want nil", err)
			}
		})
		t.Run(k.name+"/200", func(t *testing.T) {
			if err := k.list(t.Context(), authListServer(t, k.mountType, k.listPath, http.StatusOK)); err != nil {
				t.Fatalf("readable LIST returned %v, want nil", err)
			}
		})
	}
}
