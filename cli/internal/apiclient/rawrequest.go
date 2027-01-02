package apiclient

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxRawResponse caps the body DoRaw reads.
const maxRawResponse = 8 << 20

// DoRaw sends one request to a route the generated client has no operation for. It
// reuses the client's server URL, HTTP client and request editors, so the hardened TLS,
// CA pin, auth header and API-version signalling apply exactly as for generated calls.
// body, when non-nil, is sent as JSON. It returns the status code and the response body.
func (c *Client) DoRaw(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Server, "/")+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, edit := range c.RequestEditors {
		if err := edit(ctx, req); err != nil {
			return 0, nil, err
		}
	}
	doer := c.Client
	if doer == nil {
		return 0, nil, fmt.Errorf("apiclient: no HTTP client configured")
	}
	resp, err := doer.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRawResponse))
	return resp.StatusCode, raw, err
}
