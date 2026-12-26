package handlers

import (
	"net/http"

	"github.com/keyorixhq/keyorix/internal/version"
)

// VersionInfo is the response body of GET /api/v1/version (ADR-108 PR 0, docs/cli-split-inventory.md
// §5; since ADR-108 Amendment 2 the CLI only reports what it reads here, it never refuses).
// Deliberately narrow: unlike /api/v1/system/info (system.read-gated, authenticated), this
// endpoint is unauthenticated -- `keyorix status` and `doctor` show it before login -- so it
// exposes ONLY the REST API epoch, never the
// build version or commit (health.go's CVE-targeting rationale for that omission applies
// here just as much, arguably more, since this endpoint's whole purpose is to be probed
// by an unauthenticated caller before login).
type VersionInfo struct {
	// APIVersion is the server's REST API epoch (internal/version.APIVersion), the same
	// number every response carries in the Keyorix-Api-Version header.
	APIVersion int `json:"api_version"`
}

// MakeVersionHandler returns a handler for GET /api/v1/version. Registered outside any
// authenticated route group (server/http/router.go), alongside /health and /system/init --
// see this file's own VersionInfo doc comment for why it stays narrow rather than folding
// into /api/v1/system/info.
func MakeVersionHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info := VersionInfo{APIVersion: version.APIVersion}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-cache")

		if err := encodeJSONResponse(w, info); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
	}
}
