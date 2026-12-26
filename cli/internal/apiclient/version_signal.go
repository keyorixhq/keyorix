// version_signal.go -- the CLI side of ADR-108 Amendment 2. The server sends its REST API
// epoch in the Keyorix-Api-Version header on every response; the transport every client in
// this CLI is built on (hardenedTransport) hands each response to the process-wide
// versionSignal, which compares the epoch with cliversion.TargetAPIVersion and prints at most
// one line to stderr per run when they differ, or when the server sends none.
//
// It only informs. It never refuses, never changes a response and never writes to stdout, so
// a command's exit code and output are the same against any server epoch, and `--json`,
// `--quiet` and pipes stay clean. Security does not depend on it: a defective CLI release is
// answered by revoking tokens on the server.
package apiclient

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/keyorixhq/keyorix/cli/internal/cliversion"
)

// APIVersionHeader is the response header carrying the server's REST API epoch
// (server/middleware/api_version.go).
const APIVersionHeader = "Keyorix-Api-Version"

// maxEpochDigits bounds the header value this CLI parses: an epoch is a small integer, and a
// longer value (a hostile or broken server) is reported as unreadable instead of parsed.
const maxEpochDigits = 6

// versionSignal decides once per process what to say about the server's API epoch.
type versionSignal struct {
	mu         sync.Mutex
	decided    bool
	suppressed bool
	out        io.Writer
	target     int
	// server is the epoch the deciding answer carried; serverKnown is false when it sent
	// none or one this CLI cannot read. RouteMissingAdvice reads them.
	server      int
	serverKnown bool
}

var signal = &versionSignal{out: os.Stderr, target: cliversion.TargetAPIVersion}

// SuppressVersionNotice stops the stderr line for the rest of the run. `status` and `doctor`
// call it because they report the server's API version in their own output.
func SuppressVersionNotice() {
	signal.mu.Lock()
	defer signal.mu.Unlock()
	signal.suppressed = true
}

// SetVersionNoticeOutput points the notice at w and forgets any earlier decision, for tests
// in other packages; the returned func restores the previous state.
func SetVersionNoticeOutput(w io.Writer) (restore func()) {
	signal.mu.Lock()
	defer signal.mu.Unlock()
	out, decided, suppressed, server, known := signal.out, signal.decided, signal.suppressed, signal.server, signal.serverKnown
	signal.out, signal.decided, signal.suppressed, signal.server, signal.serverKnown = w, false, false, 0, false
	return func() {
		signal.mu.Lock()
		defer signal.mu.Unlock()
		signal.out, signal.decided, signal.suppressed, signal.server, signal.serverKnown = out, decided, suppressed, server, known
	}
}

// observe looks at one response. Only answers to API paths count: the bundled web tier
// answers /health itself, without the header, and must not read as an old server. A 502, 503
// or 504 without the header is not a verdict either: a proxy in front of the server sent it.
func (s *versionSignal) observe(resp *http.Response) {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil || !strings.Contains(resp.Request.URL.Path, "/api/") {
		return
	}
	values := resp.Header.Values(APIVersionHeader)
	if len(values) == 0 {
		switch resp.StatusCode {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.decided {
		return
	}
	s.decided = true
	if len(values) > 0 {
		s.server, s.serverKnown = parseEpoch(values)
	}
	if s.suppressed {
		return
	}
	if msg := versionNotice(values, s.target); msg != "" {
		_, _ = fmt.Fprintln(s.out, msg)
	}
}

// versionNotice returns the one line to print for the header values a server sent, or ""
// when the server's epoch equals target. The raw header value is never part of the line:
// only a parsed, bounded integer is, so nothing a server sends reaches the terminal as is.
func versionNotice(values []string, target int) string {
	built := fmt.Sprintf("this CLI (%s) was built for API version %d", cliversion.Version, target)
	if len(values) == 0 {
		return "Warning: the server does not report its API version, so it is older than " + built +
			": update the server (commands it does not know will fail)."
	}
	server, ok := parseEpoch(values)
	switch {
	case !ok:
		return "Warning: the server sent an API version this CLI cannot read; " + built +
			": check the server and any proxy in front of it."
	case server == target:
		return ""
	case server > target:
		return fmt.Sprintf("Warning: the server uses API version %d and %s: update the CLI (commands the server changed may fail).", server, built)
	default:
		return fmt.Sprintf("Warning: the server uses API version %d and %s: update the server, or use a CLI built for API version %d (commands the server does not know will fail).", server, built, server)
	}
}

// parseEpoch accepts one value (or the same value repeated, as a proxy may duplicate a
// header) of 1 to maxEpochDigits ASCII digits. Anything else -- a sign, spaces inside,
// control characters, two different values, a huge number -- is unreadable.
func parseEpoch(values []string) (int, bool) {
	first := strings.TrimSpace(values[0])
	for _, v := range values[1:] {
		if strings.TrimSpace(v) != first {
			return 0, false
		}
	}
	if first == "" || len(first) > maxEpochDigits {
		return 0, false
	}
	for _, r := range first {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(first)
	return n, err == nil
}

// UserAgent is the User-Agent every request of this CLI carries, so an administrator can
// see which CLI build called (sessions list, the login audit event, secret access history).
// The version is information only, like the server's epoch: nothing is allowed or refused
// because of it.
func UserAgent() string {
	return "keyorix-cli/" + cliversion.Version
}

// versionSignalTransport sets the CLI's User-Agent on every request and hands every
// response to signal, returning it unchanged.
type versionSignalTransport struct {
	base http.RoundTripper
}

func (t *versionSignalTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// A RoundTripper must not modify the caller's request: set the header on a clone.
	req = req.Clone(req.Context())
	req.Header.Set("User-Agent", UserAgent())
	resp, err := t.base.RoundTrip(req)
	if err == nil {
		signal.observe(resp)
	}
	return resp, err
}
