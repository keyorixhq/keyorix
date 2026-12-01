package http

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// security.txt is published on keyorix.com, not served by the product
// (docs/security/security-txt.md, Andrei 2026-11-28). The product server must
// answer 404 for both RFC 9116 paths. Before this, both fell through to the SPA
// shell: 200 text/html, which a scanner reads as a broken security.txt.

var securityTxtPaths = []string{"/.well-known/security.txt", "/security.txt"}

func assertCleanSecurityTxt404(t *testing.T, h http.Handler, method, target, accept string) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equalf(t, http.StatusNotFound, rec.Code, "%s %s (Accept %q)", method, target, accept)
	assert.NotContainsf(t, rec.Header().Get("Content-Type"), "text/html", "%s %s: SPA shell served", method, target)
	assert.NotContainsf(t, strings.ToLower(rec.Body.String()), "<!doctype", "%s %s: HTML body", method, target)
}

func TestWebUISecurityTxtIs404(t *testing.T) {
	dist := syntheticDist(t)
	// A file at the path inside the served build must not change the answer: the
	// product never serves security.txt, whatever a deployment's web root holds.
	require.NoError(t, os.MkdirAll(dist+"/.well-known", 0o750))
	require.NoError(t, os.WriteFile(dist+"/.well-known/security.txt", []byte("Contact: x\n"), 0o600))
	require.NoError(t, os.WriteFile(dist+"/security.txt", []byte("Contact: x\n"), 0o600))

	for name, fsys := range map[string]http.FileSystem{
		"on-disk":  http.Dir(dist),
		"embedded": http.FS(os.DirFS(dist)),
	} {
		t.Run(name, func(t *testing.T) {
			h := staticRouter(fsys)
			for _, p := range securityTxtPaths {
				for _, accept := range []string{"", "text/html", "*/*", "text/plain"} {
					for _, m := range []string{http.MethodGet, http.MethodHead} {
						assertCleanSecurityTxt404(t, h, m, p, accept)
					}
				}
			}
		})
	}
}

// Only the two exact paths: the SPA fallback for every other path, including
// other dot paths and near-misses, is unchanged.
func TestWebUISecurityTxtDoesNotWidenTo404(t *testing.T) {
	h := staticRouter(http.Dir(syntheticDist(t)))
	for _, p := range []string{"/security", "/security.txt.bak", "/.well-known/other.txt", "/admin/security.txt", "/some/spa/route"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Equalf(t, http.StatusOK, rec.Code, "GET %s must still get the SPA shell", p)
	}
}

// Through the whole production router (NewRouter and its middleware).
func TestWebUISecurityTxtThroughNewRouter(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Server.HTTP.WebAssetsPath = syntheticDist(t)
	router, err := NewRouter(cfg, core.NewKeyorixCore(store.NewLocalStorage(db)))
	require.NoError(t, err)

	for _, p := range securityTxtPaths {
		assertCleanSecurityTxt404(t, router, http.MethodGet, p, "text/html")
		assertCleanSecurityTxt404(t, router, http.MethodHead, p, "")
	}
}
