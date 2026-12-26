package cmd

import (
	"context"
	"fmt"
	"net/http"
	"os"

	"github.com/keyorixhq/keyorix/migrate/internal/apiclient"
	"github.com/keyorixhq/keyorix/migrate/internal/httpsafe"
)

// caFileFlag is the global --ca-file flag (root.go); caFileEnv names its environment form, the same
// variable the keyorix CLI reads.
var caFileFlag string

const caFileEnv = "KEYORIX_CA_FILE"

// resolveServer applies the precedence flag > env var. Not a credential (a URL, not a
// secret) so it has no --*-file counterpart, unlike the token (resolveCredential).
func resolveServer(flagServer string) (string, error) {
	serverURL := flagServer
	if serverURL == "" {
		serverURL = os.Getenv("KEYORIX_SERVER")
	}
	if serverURL == "" {
		return "", fmt.Errorf("no server configured: use --server or $KEYORIX_SERVER")
	}
	return serverURL, nil
}

// newAPIClient builds a generated client against serverURL, attaching an Authorization header
// -- identical pattern to cli/cmd/client.go's newAPIClient (ADR-108's REST+PAT precedent).
// When --ca-file or $KEYORIX_CA_FILE names a CA file, the Keyorix server's TLS certificate is
// verified against exactly that file (it replaces the system roots); without one the system
// roots apply, as before. TLS verification is never switched off.
func newAPIClient(serverURL, token string) (*apiclient.ClientWithResponses, error) {
	opts := []apiclient.ClientOption{apiclient.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	})}
	if path, src := resolveCAFile(); path != "" {
		pool, err := httpsafe.LoadCAPool(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", src, err)
		}
		hc, err := httpsafe.ClientWithRoots(pool)
		if err != nil {
			return nil, err
		}
		hc.Transport = httpsafe.RetryTransport{Base: hc.Transport}
		opts = append(opts, apiclient.WithHTTPClient(hc))
	} else {
		// 429/503 from the server's rate limiter are retried with backoff (httpsafe.RetryTransport);
		// without it a run over a few hundred secrets loses most items to the default limit.
		opts = append(opts, apiclient.WithHTTPClient(&http.Client{Transport: httpsafe.RetryTransport{}}))
	}
	return apiclient.NewClientWithResponses(serverURL, opts...)
}

// resolveCAFile applies the precedence --ca-file > $KEYORIX_CA_FILE and names which one won, for
// the error text.
func resolveCAFile() (path, source string) {
	if caFileFlag != "" {
		return caFileFlag, "--ca-file"
	}
	if v := os.Getenv(caFileEnv); v != "" {
		return v, caFileEnv
	}
	return "", ""
}
